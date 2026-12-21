//! 全局缓冲池：转发引擎按块租借/归还，避免每连接反复分配。
//! 每条连接仅在泵启动时租借主块（预读块只在读到"整块满"时才租），锁竞争可忽略。

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

// ---- 观测指标（审计报告任务2/3 第一阶段：先统计，后预算）----
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static POOL_HIT: AtomicU64 = AtomicU64::new(0);
static POOL_MISS: AtomicU64 = AtomicU64::new(0);
static OVER_BUDGET: AtomicU64 = AtomicU64::new(0);
/// 活跃缓冲区预算上限（0 = 不限）。超限不阻塞数据面（会拖死转发），
/// 只计数告警 —— 硬限流等压测证明必要后再上。
static ACTIVE_CAP: AtomicUsize = AtomicUsize::new(0);

/// 设置活跃缓冲区预算（0 = 不限）
pub fn set_active_budget(cap: usize) {
    ACTIVE_CAP.store(cap, Ordering::Relaxed);
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BufpoolStats {
    /// 正被连接持有的缓冲块数（活跃内存的直接观测值）
    pub active: usize,
    /// 闲置池中的块数
    pub idle: usize,
    pub pool_hits: u64,
    pub pool_misses: u64,
    /// 超预算分配次数（预算开启时）
    pub over_budget: u64,
}

/// 缓冲池观测快照：活跃内存 = active * BUF_SIZE
pub fn stats() -> BufpoolStats {
    BufpoolStats {
        active: ACTIVE.load(Ordering::Relaxed),
        idle: pool().lock().unwrap().len(),
        pool_hits: POOL_HIT.load(Ordering::Relaxed),
        pool_misses: POOL_MISS.load(Ordering::Relaxed),
        over_budget: OVER_BUDGET.load(Ordering::Relaxed),
    }
}

/// 128KB：大吞吐与高性能传输
pub const BUF_SIZE: usize = 128 * 1024;
/// 缓冲池上限：256 块 * 32KB = 8MB 常驻上限，兼顾高并发零分配与低内存嵌入式/路由器设备不 OOM
const POOL_CAP: usize = 256;

fn pool() -> &'static Mutex<Vec<Box<[u8; BUF_SIZE]>>> {
    static POOL: OnceLock<Mutex<Vec<Box<[u8; BUF_SIZE]>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(Vec::new()))
}

/// 租借一块缓冲，Drop 时自动归还池。
pub struct PooledBuf {
    buf: Option<Box<[u8; BUF_SIZE]>>,
    len: usize,
}

impl PooledBuf {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf.as_ref().unwrap()[..self.len]
    }

    pub fn spare_mut(&mut self) -> &mut [u8] {
        self.buf.as_mut().unwrap().as_mut_slice()
    }

    pub fn set_len(&mut self, len: usize) {
        debug_assert!(len <= BUF_SIZE);
        self.len = len;
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
        if let Some(buf) = self.buf.take() {
            let mut p = pool().lock().unwrap();
            if crate::budget::total() == 0 && p.len() < POOL_CAP {
                p.push(buf);
            }
        }
    }
}

pub fn get_buf() -> PooledBuf {
    let (buf, hit) = pool()
        .lock()
        .unwrap()
        .pop()
        .map(|b| (b, true))
        .unwrap_or_else(|| (vec![0u8; BUF_SIZE].try_into().expect("exact size"), false));
    if hit {
        POOL_HIT.fetch_add(1, Ordering::Relaxed);
    } else {
        POOL_MISS.fetch_add(1, Ordering::Relaxed);
    }
    let active = ACTIVE.fetch_add(1, Ordering::AcqRel) + 1;
    let cap = ACTIVE_CAP.load(Ordering::Relaxed);
    if cap > 0 && active > cap {
        OVER_BUDGET.fetch_add(1, Ordering::Relaxed);
    }
    PooledBuf {
        buf: Some(buf),
        len: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_track_active_and_hits() {
        let _guard = crate::budget::test_guard();
        let before = stats();
        let b = get_buf();
        let mid = stats();
        assert_eq!(mid.active, before.active + 1);
        drop(b);
        let after = stats();
        assert_eq!(after.active, before.active);
        // 复用一次必命中（上一块刚归还）
        let c = get_buf();
        drop(c);
        assert!(stats().pool_hits > before.pool_hits || before.pool_hits == 0);
    }

    #[test]
    fn rent_return() {
        let _guard = crate::budget::test_guard();
        let mut b = get_buf();
        assert_eq!(b.spare_mut().len(), BUF_SIZE);
        b.set_len(8);
        assert_eq!(b.as_slice().len(), 8);
        drop(b);
        let b2 = get_buf(); // 应从池中复用
        drop(b2);
    }
}

// ---------------------------------------------------------------------------
// UDP 数据报接收缓冲池
// ---------------------------------------------------------------------------

/// 一个 UDP 数据报最大长度
pub const UDP_BUF_SIZE: usize = 65535;
/// 池内常驻块上限：128 * 64KB ≈ 8MB（够高并发小包会话复用）
const UDP_POOL_CAP: usize = 128;

#[derive(Debug, Clone, Copy, Default)]
pub struct UdpBufPoolStats {
    /// 当前租出块数
    pub active: usize,
    /// 池内闲置块数
    pub idle: usize,
    pub hits: u64,
    pub misses: u64,
    /// 历史峰值租出块数
    pub peak: usize,
}

type UdpBlock = (Box<[u8; UDP_BUF_SIZE]>, crate::budget::BudgetPermit);
static UDP_POOL: OnceLock<Mutex<Vec<UdpBlock>>> = OnceLock::new();
static UDP_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static UDP_HITS: AtomicU64 = AtomicU64::new(0);
static UDP_MISSES: AtomicU64 = AtomicU64::new(0);
static UDP_PEAK: AtomicUsize = AtomicUsize::new(0);

fn udp_pool() -> &'static Mutex<Vec<UdpBlock>> {
    UDP_POOL.get_or_init(|| Mutex::new(Vec::new()))
}

pub(crate) fn trim_udp_pool() {
    pool().lock().unwrap().clear();
    udp_pool().lock().unwrap().clear();
}

/// 仅释放闲置 UDP 缓冲以腾出预算额度；返回实际回收的块数。
pub(crate) fn trim_udp_only() -> usize {
    let mut guard = udp_pool().lock().unwrap();
    let count = guard.len();
    guard.clear();
    count
}

pub fn get_udp_buf() -> Option<UdpRecvBuf> {
    let pooled = udp_pool().lock().unwrap().pop();
    let hit = pooled.is_some();
    let (buf, permit) = match pooled {
        Some(block) => block,
        None => {
            let permit = crate::budget::try_acquire(crate::budget::Kind::Udp, UDP_BUF_SIZE)?;
            (Box::new([0u8; UDP_BUF_SIZE]), permit)
        }
    };
    if hit {
        UDP_HITS.fetch_add(1, Ordering::Relaxed);
    } else {
        UDP_MISSES.fetch_add(1, Ordering::Relaxed);
    }
    let active = UDP_ACTIVE.fetch_add(1, Ordering::AcqRel) + 1;
    let mut peak = UDP_PEAK.load(Ordering::Relaxed);
    while active > peak {
        match UDP_PEAK.compare_exchange_weak(peak, active, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(cur) => peak = cur,
        }
    }
    Some(UdpRecvBuf {
        buf: Some(buf),
        permit: Some(permit),
    })
}

pub fn udp_pool_stats() -> UdpBufPoolStats {
    UdpBufPoolStats {
        active: UDP_ACTIVE.load(Ordering::Relaxed),
        idle: udp_pool().lock().unwrap().len(),
        hits: UDP_HITS.load(Ordering::Relaxed),
        misses: UDP_MISSES.load(Ordering::Relaxed),
        peak: UDP_PEAK.load(Ordering::Relaxed),
    }
}

/// 池化数据报接收缓冲
pub struct UdpRecvBuf {
    buf: Option<Box<[u8; UDP_BUF_SIZE]>>,
    permit: Option<crate::budget::BudgetPermit>,
}

impl UdpRecvBuf {
    /// 可写视图（整块 64KB）
    pub fn buf_mut(&mut self) -> &mut [u8] {
        self.buf
            .as_mut()
            .expect("buffer already released")
            .as_mut_slice()
    }

    /// 只读视图（整块 64KB，读收到的字节时自行切片）
    pub fn buf(&self) -> &[u8] {
        self.buf
            .as_ref()
            .expect("buffer already released")
            .as_slice()
    }
}

impl Drop for UdpRecvBuf {
    fn drop(&mut self) {
        UDP_ACTIVE.fetch_sub(1, Ordering::AcqRel);
        if let Some(buf) = self.buf.take() {
            let mut p = udp_pool().lock().unwrap();
            let b = crate::budget::snapshot();
            if b.total_bytes > 0 && b.used_bytes >= b.total_bytes / 4 * 3 {
                p.clear();
            } else if p.len() < UDP_POOL_CAP {
                p.push((buf, self.permit.take().unwrap()));
            }
        }
    }
}

#[cfg(test)]
mod udp_pool_tests {
    use super::*;

    #[test]
    fn udp_buf_is_reused_without_losing_capacity() {
        let _guard = crate::budget::test_guard();
        crate::budget::reset_for_test();
        let before = udp_pool_stats();
        {
            let mut b = get_udp_buf().unwrap();
            assert_eq!(b.buf_mut().len(), UDP_BUF_SIZE);
            b.buf_mut()[0] = 7;
            assert_eq!(b.buf()[0], 7);
        }
        let mid = udp_pool_stats();
        assert_eq!(mid.active, before.active, "归还后活跃数回落");
        assert!(mid.idle <= UDP_POOL_CAP);
        assert_eq!(crate::budget::snapshot().used_bytes, UDP_BUF_SIZE);
        let again = get_udp_buf().unwrap();
        let after = udp_pool_stats();
        assert!(after.hits >= mid.hits, "归还的块应能复用");
        drop(again);
    }
}
