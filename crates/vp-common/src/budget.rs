//! 统一连接资源预算：TCP / UDP / DNS 共享一份内存与任务配额。
//!
//! 目的：单类业务（例如 TCP 大并发或 DNS 突发）无法把进程内存吃干，
//! 超限一侧先被削峰，其它类别仍有可用额度。

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

/// 资源类别
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Tcp,
    Udp,
    Dns,
}

impl Kind {
    fn index(self) -> usize {
        match self {
            Kind::Tcp => 0,
            Kind::Udp => 1,
            Kind::Dns => 2,
        }
    }
}

const KINDS: usize = 3;

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct BudgetSnapshot {
    /// 总预算（字节，0 = 不限）
    pub total_bytes: usize,
    /// 已占用（字节，所有类别合计）
    pub used_bytes: usize,
    pub tcp_bytes: usize,
    pub udp_bytes: usize,
    pub dns_bytes: usize,
    /// 因超预算被拒绝的申请次数
    pub rejected: u64,
    /// 历史峰值占用（字节）
    pub peak_bytes: usize,
}

struct Inner {
    lock: Mutex<()>,
    used: [AtomicUsize; KINDS],
    /// 各类别自己的配额（字节，0 = 用总预算）
    share: [AtomicUsize; KINDS],
    total: AtomicUsize,
    rejected: AtomicU64,
    peak: AtomicUsize,
}

fn inner() -> &'static Inner {
    static INNER: OnceLock<Inner> = OnceLock::new();
    INNER.get_or_init(|| Inner {
        lock: Mutex::new(()),
        used: std::array::from_fn(|_| AtomicUsize::new(0)),
        share: std::array::from_fn(|_| AtomicUsize::new(0)),
        total: AtomicUsize::new(0),
        rejected: AtomicU64::new(0),
        peak: AtomicUsize::new(0),
    })
}

/// 配置总预算（0 = 不限）。重复调用会热更预算。
pub fn configure(total_bytes: usize) {
    crate::bufpool::trim_udp_pool();
    let _lock = inner().lock.lock().unwrap();
    inner().total.store(total_bytes, Ordering::Relaxed);
}

/// 配置某个类别的配额（0 = 仅受总预算约束）
pub fn configure_share(kind: Kind, bytes: usize) {
    inner().share[kind.index()].store(bytes, Ordering::Relaxed);
}

/// 申请 `bytes` 字节额度。返回 None = 超预算（调用方决定拒绝请求还是降级）。
pub fn try_acquire(kind: Kind, bytes: usize) -> Option<BudgetPermit> {
    let i = inner();
    for attempt in 0..2 {
        // Serialize cross-category admission. Dropping a permit only releases capacity.
        let lock = i.lock.lock().unwrap();
        let share = i.share[kind.index()].load(Ordering::Relaxed);
        let total = total();
        let current = snapshot();
        let new_total = current.used_bytes.checked_add(bytes);
        let reserve = i.share[Kind::Dns.index()]
            .load(Ordering::Relaxed)
            .min(total);
        let over_budget = new_total.is_none()
            || (share != 0 && bytes > share.saturating_sub(active(kind)))
            || (total != 0
                && (bytes > total.saturating_sub(current.used_bytes)
                    || (kind != Kind::Dns
                        && bytes
                            > (total - reserve)
                                .saturating_sub(current.tcp_bytes + current.udp_bytes))));
        if !over_budget {
            let used_total = new_total.unwrap();
            i.used[kind.index()].fetch_add(bytes, Ordering::Relaxed);
            let mut peak = i.peak.load(Ordering::Relaxed);
            while used_total > peak {
                match i.peak.compare_exchange_weak(
                    peak,
                    used_total,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(cur) => peak = cur,
                }
            }
            return Some(BudgetPermit { kind, bytes });
        }
        drop(lock);
        // 闲置 UDP 缓冲池仍持有着 BudgetPermit；超限拒前先释放闲置 UDP 块再重试一次，避免误杀 TCP/DNS。
        if attempt == 0 && crate::bufpool::trim_udp_only() > 0 {
            continue;
        }
        i.rejected.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    None
}

/// 某类别当前占用（字节）
pub fn active(kind: Kind) -> usize {
    inner().used[kind.index()].load(Ordering::Relaxed)
}

/// 总预算（字节，0 = 不限）
pub fn total() -> usize {
    inner().total.load(Ordering::Relaxed)
}

/// 剩余可用额度（总预算为 0 时返回 None = 不限）
pub fn remaining() -> Option<usize> {
    let total = inner().total.load(Ordering::Relaxed);
    if total == 0 {
        return None;
    }
    let used: usize = snapshot().used_bytes;
    Some(total.saturating_sub(used))
}

pub fn snapshot() -> BudgetSnapshot {
    let i = inner();
    let tcp = i.used[0].load(Ordering::Relaxed);
    let udp = i.used[1].load(Ordering::Relaxed);
    let dns = i.used[2].load(Ordering::Relaxed);
    BudgetSnapshot {
        total_bytes: i.total.load(Ordering::Relaxed),
        used_bytes: tcp + udp + dns,
        tcp_bytes: tcp,
        udp_bytes: udp,
        dns_bytes: dns,
        rejected: i.rejected.load(Ordering::Relaxed),
        peak_bytes: i.peak.load(Ordering::Relaxed),
    }
}

/// 额度凭证：Drop 时归还
#[derive(Debug)]
pub struct BudgetPermit {
    kind: Kind,
    bytes: usize,
}

impl BudgetPermit {
    pub fn bytes(&self) -> usize {
        self.bytes
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// 原地缩容额度：直接归还差额，避免高压下先增后减导致缩容失败或误计拒绝。
    pub fn shrink_to(&mut self, next: usize) {
        if next < self.bytes {
            let diff = self.bytes - next;
            inner().used[self.kind.index()].fetch_sub(diff, Ordering::AcqRel);
            self.bytes = next;
        }
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        inner().used[self.kind.index()].fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

// ---------------------------------------------------------------------------
// TCP 转发缓冲档位：按预算压力动态选档
// ---------------------------------------------------------------------------

/// 紧凑档：交互式/高并发压力下使用（上行 8KB，下行 32KB）
pub const TCP_COMPACT: (usize, usize) = (8 * 1024, 32 * 1024);
/// 常规档：网页/普通下载（上行 32KB，下行 128KB）
pub const TCP_NORMAL: (usize, usize) = (32 * 1024, 128 * 1024);
/// 大吞吐档：预算宽裕时的视频/大文件（上行 64KB，下行 256KB）
pub const TCP_BULK: (usize, usize) = (64 * 1024, 256 * 1024);

/// One transfer direction. Grow only after sustained full reads, never by
/// connection count alone. Both buffers are charged during a replacement.
pub struct RelayBuffer {
    pub data: Box<[u8]>,
    _permit: BudgetPermit,
    sizes: [usize; 3],
    streak: usize,
    last: std::time::Instant,
}

impl RelayBuffer {
    pub fn new(download: bool) -> Option<Self> {
        let sizes = if download {
            [TCP_COMPACT.1, TCP_NORMAL.1, TCP_BULK.1]
        } else {
            [TCP_COMPACT.0, TCP_NORMAL.0, TCP_BULK.0]
        };
        let permit = try_acquire(Kind::Tcp, sizes[0])?;
        Some(Self {
            data: vec![0; sizes[0]].into_boxed_slice(),
            _permit: permit,
            sizes,
            streak: 0,
            last: std::time::Instant::now(),
        })
    }

    /// Called only after the previous contents have been fully written.
    pub fn observe(&mut self, n: usize) {
        let now = std::time::Instant::now();
        let idle = now.duration_since(self.last).as_secs() >= 2;
        self.last = now;
        let len = self.data.len();
        self.streak = if !idle && n == len {
            self.streak + 1
        } else {
            0
        };
        if !idle && self.streak < 4 {
            return;
        }
        self.streak = 0;
        let snap = snapshot();
        let tight = snap.total_bytes > 0 && snap.used_bytes >= snap.total_bytes / 4 * 3;
        let next = if idle || tight {
            self.sizes[0]
        } else if len == self.sizes[0] {
            self.sizes[1]
        } else {
            self.sizes[2]
        };
        if next < len {
            self.data = vec![0; next].into_boxed_slice();
            self._permit.shrink_to(next);
        } else if next > len
            && let Some(permit) = try_acquire(Kind::Tcp, next)
        {
            self.data = vec![0; next].into_boxed_slice();
            self._permit = permit;
        }
    }
}

/// 测试用：重置所有计数（不影响生产路径）
#[doc(hidden)]
pub fn reset_for_test() {
    crate::bufpool::trim_udp_pool();
    let i = inner();
    for k in 0..KINDS {
        i.used[k].store(0, Ordering::Relaxed);
        i.share[k].store(0, Ordering::Relaxed);
    }
    i.total.store(0, Ordering::Relaxed);
    i.rejected.store(0, Ordering::Relaxed);
    i.peak.store(0, Ordering::Relaxed);
}

/// 串行化测试：预算为进程级共享状态
pub fn test_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_budget_rejects_and_releases() {
        let _g = test_guard();
        reset_for_test();
        configure(1000);
        let a = try_acquire(Kind::Tcp, 600).unwrap();
        assert!(try_acquire(Kind::Tcp, 600).is_none(), "超总预算应被拒绝");
        assert!(try_acquire(Kind::Udp, 400).is_some(), "其它类别仍可申请");
        drop(a);
        assert!(try_acquire(Kind::Tcp, 600).is_some());
        let snap = snapshot();
        assert_eq!(snap.rejected, 1);
        assert!(snap.peak_bytes >= 1000);
        reset_for_test();
    }

    #[test]
    fn relay_tier_follows_pressure() {
        let _g = test_guard();
        reset_for_test();
        configure(96 * 1024 * 1024);
        let mut b = RelayBuffer::new(false).unwrap();
        assert_eq!(b.data.len(), TCP_COMPACT.0);
        for _ in 0..8 {
            b.observe(b.data.len());
        }
        assert_eq!(b.data.len(), TCP_BULK.0);
        b.last -= std::time::Duration::from_secs(3);
        b.observe(1);
        assert_eq!(b.data.len(), TCP_COMPACT.0);
        drop(b);
        let held: Vec<_> = (0..4000).filter_map(|_| RelayBuffer::new(true)).collect();
        assert_eq!(held.len(), 3072);
        assert_eq!(snapshot().used_bytes, total());
        assert!(crate::get_udp_buf().is_none());
        drop(held);
        assert_eq!(snapshot().used_bytes, 0);
        reset_for_test();
    }

    #[test]
    fn parallel_admission_reserves_dns() {
        let _g = test_guard();
        reset_for_test();
        configure(1024);
        configure_share(Kind::Dns, 128);
        let workers: Vec<_> = (0..16)
            .map(|n| {
                std::thread::spawn(move || {
                    try_acquire(if n % 2 == 0 { Kind::Tcp } else { Kind::Udp }, 128)
                })
            })
            .collect();
        let permits: Vec<_> = workers
            .into_iter()
            .filter_map(|w| w.join().unwrap())
            .collect();
        assert_eq!(permits.len(), 7);
        assert!(try_acquire(Kind::Dns, 128).is_some());
        drop(permits);
        reset_for_test();
    }

    #[test]
    fn kind_share_isolated() {
        let _g = test_guard();
        reset_for_test();
        configure(10_000);
        configure_share(Kind::Dns, 500);
        let p = try_acquire(Kind::Dns, 400).unwrap();
        assert!(
            try_acquire(Kind::Dns, 400).is_none(),
            "DNS 配额内超额应被拒绝"
        );
        assert!(
            try_acquire(Kind::Tcp, 400).is_some(),
            "TCP 不受 DNS 配额影响"
        );
        drop(p);
        assert!(try_acquire(Kind::Dns, 400).is_some());
        reset_for_test();
    }

    #[test]
    fn relay_buffer_shrinks_under_full_budget_without_rejections() {
        let _g = test_guard();
        reset_for_test();
        let mut buf = RelayBuffer::new(false).unwrap();
        for _ in 0..8 {
            buf.observe(buf.data.len());
        }
        assert_eq!(buf.data.len(), TCP_BULK.0);
        // 把总预算卡死在当前刚好满额：触发 tight 缩容时绝不能因为余量不足而失败或误计 rejected
        configure(snapshot().used_bytes);
        buf.last -= std::time::Duration::from_secs(3);
        buf.observe(1);
        assert_eq!(buf.data.len(), TCP_COMPACT.0);
        assert_eq!(snapshot().used_bytes, TCP_COMPACT.0);
        assert_eq!(snapshot().rejected, 0);
        drop(buf);
        reset_for_test();
    }

    #[test]
    fn idle_udp_pool_is_trimmed_when_tcp_hits_budget() {
        let _g = test_guard();
        reset_for_test();
        let cap = crate::bufpool::UDP_BUF_SIZE + 8192;
        configure(cap);
        {
            let _udp = crate::get_udp_buf().unwrap();
        }
        // 空闲 UDP 块留在池内占用了 UDP_BUF_SIZE；此时申请大 TCP 块必须自动先清 UDP 池
        let tcp = try_acquire(Kind::Tcp, cap).expect("清空闲置 UDP 池后应放出完整预算");
        assert_eq!(snapshot().rejected, 0);
        drop(tcp);
        reset_for_test();
    }
}
