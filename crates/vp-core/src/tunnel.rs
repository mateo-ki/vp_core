//! 双向转发引擎（性能核心）：
//! - 每连接两个泵任务，方向间并行
//! - 池化缓冲，读满写透
//! - 半关闭传播（EOF -> shutdown 对端写侧）
//! - 连接表/统计挂载

use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::task::JoinHandle;
use vp_common::{Stats, get_buf};

use crate::conn_table::{CancelToken, ConnMeta, ConnTable};
use crate::rate_limit::{BandwidthLimiter, BrutalPacer, TokenBucket};
#[cfg(target_os = "linux")]
use crate::splice;
use crate::stream::ProxyStream;
use crate::user::UserAccount;

#[derive(Default, Clone)]
pub struct RelayHook {
    pub table: Option<Arc<ConnTable>>,
    pub meta: Option<ConnMeta>,
    pub stats: Option<Arc<Stats>>,
    pub user: Option<Arc<UserAccount>>,
    pub limiter: Option<Arc<BandwidthLimiter>>,
    pub brutal: Option<Arc<BrutalPacer>>,
}

/// RAII 连接清理守卫：确保无论任务是正常结束、遇到 panic 还是被上层取消 (cancelled/aborted)，
/// 均自动清理连接表、关闭统计并终止泵任务，杜绝幽灵连接残留与内存泄漏。
struct RelayGuard {
    table: Option<Arc<ConnTable>>,
    id: Option<u64>,
    stats: Option<Arc<Stats>>,
    user: Option<Arc<UserAccount>>,
    cancel: Option<CancelToken>,
    t1: Option<tokio::task::AbortHandle>,
    t2: Option<tokio::task::AbortHandle>,
}

impl Drop for RelayGuard {
    fn drop(&mut self) {
        // 转发任务退出即触发取消，任何挂在同一连接上的子任务都随之收尾。
        if let Some(c) = self.cancel.take() {
            c.cancel();
        }
        if let Some(h) = self.t1.take() {
            h.abort();
        }
        if let Some(h) = self.t2.take() {
            h.abort();
        }
        if let (Some(t), Some(id)) = (&self.table, self.id.take()) {
            t.remove(id);
        }
        if let Some(s) = self.stats.take() {
            s.conn_close();
        }
        if let Some(u) = self.user.take() {
            u.conn_close();
        }
    }
}

enum Dir {
    Up,
    Down,
}

/// 排空某侧全部预读层的未消费字节并写出至对端。
/// 预读层可能多层叠加（嗅探层 PeekedStream 之下还有 mixed 前缀层 PrefixedStream），
/// 必须循环排空至 None —— 单次 if 会漏掉下层的前缀字节。返回 false 表示写出失败。
/// 层数有界（至多嗅探 + 前缀两层），上限 4 纯属防御。
#[cfg(target_os = "linux")]
async fn drain_side(
    src: &mut Box<dyn ProxyStream>,
    dst: &mut Box<dyn ProxyStream>,
    moved: &mut u64,
) -> bool {
    for _ in 0..4 {
        match src.unconsumed_peek() {
            Some(peek) if !peek.is_empty() => {
                let len = peek.len();
                if dst.write_all(peek).await.is_err() {
                    return false;
                }
                src.consume_peek(len);
                *moved += len as u64;
            }
            _ => return true,
        }
    }
    true
}

/// Count bytes accepted by the destination. Reads may run ahead when a
/// tunnel is backpressured, and a cancelled relay may never return totals.
struct CountWrite<'a, S: ?Sized> {
    inner: &'a mut S,
    counter: &'a AtomicU64,
    global: Option<(&'a Stats, bool)>,
}

impl<S: AsyncRead + ?Sized + Unpin> AsyncRead for CountWrite<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        rb: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_read(cx, rb)
    }
}

impl<S: AsyncWrite + ?Sized + Unpin> AsyncWrite for CountWrite<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut *this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            this.counter.fetch_add(n as u64, Ordering::Relaxed);
            if let Some((stats, download)) = this.global {
                if download {
                    stats.add_down(n as u64);
                } else {
                    stats.add_up(n as u64);
                }
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

// Flush buffered transports when reads stall. Each direction keeps its own
// half-close and can resize only between completed writes.
async fn adaptive_copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    download: bool,
) -> io::Result<()> {
    let mut buf = vp_common::budget::RelayBuffer::new(download)
        .ok_or_else(|| io::Error::other("TCP buffer budget exhausted"))?;
    let initial = buf.data.len();
    let mut dirty = false;
    loop {
        let expanded = buf.data.len() > initial;
        let read = poll_fn(|cx| {
            let mut rb = ReadBuf::new(&mut buf.data);
            match Pin::new(&mut reader).poll_read(cx, &mut rb) {
                Poll::Ready(r) => Poll::Ready(r.map(|_| rb.filled().len())),
                Poll::Pending => {
                    if dirty {
                        std::task::ready!(Pin::new(&mut writer).poll_flush(cx))?;
                        dirty = false;
                    }
                    Poll::Pending
                }
            }
        });
        let n = if expanded {
            match tokio::time::timeout(std::time::Duration::from_secs(2), read).await {
                Ok(n) => n?,
                Err(_) => {
                    buf.observe(0);
                    continue;
                }
            }
        } else {
            read.await?
        };
        if n == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&buf.data[..n]).await?;
        dirty = true;
        buf.observe(n);
        tokio::task::consume_budget().await;
    }
}

/// 双向转发。返回 (up, down) 字节数。任何一侧结束都会向对端传播关闭。
pub async fn relay(
    #[allow(unused_mut)] mut left: Box<dyn ProxyStream>,
    #[allow(unused_mut)] mut right: Box<dyn ProxyStream>,
    hook: RelayHook,
) -> (u64, u64) {
    // Linux 裸 socket 直连：splice 零拷贝快速路径（数据不过用户态）。
    // 在当前任务内直接 join（relay 本身就是每连接 spawn 的任务，abort 语义不变）；
    // 建管道失败发生在任何数据移动之前，撤销注册后落回通用泵。
    #[cfg(target_os = "linux")]
    {
        let has_qos = hook.limiter.is_some() || hook.user.is_some();
        if !has_qos && left.raw_socket().is_some() && right.raw_socket().is_some() {
            // 若某侧持有嗅探/预读未消费的首包字节，在切入内核态 splice 前先写出至对端，防首包丢失
            let mut pre_up = 0u64;
            let mut pre_down = 0u64;
            let drain_ok = drain_side(&mut left, &mut right, &mut pre_up).await
                && drain_side(&mut right, &mut left, &mut pre_down).await;
            if drain_ok {
                if let (Some(a), Some(b)) = (left.raw_socket(), right.raw_socket()) {
                    let registered = match (&hook.table, &hook.meta) {
                        (Some(t), Some(m)) => {
                            if let Some(s) = &hook.stats {
                                s.conn_open();
                                if pre_up > 0 {
                                    s.add_up(pre_up);
                                }
                                if pre_down > 0 {
                                    s.add_down(pre_down);
                                }
                            }
                            Some(t.register(m.clone()))
                        }
                        _ => None,
                    };
                    let cancel = registered
                        .as_ref()
                        .map(|rc| rc.cancel.clone())
                        .unwrap_or_default();
                    let splice_guard = RelayGuard {
                        table: hook.table.clone(),
                        id: registered.as_ref().map(|rc| rc.id),
                        stats: if registered.is_some() {
                            hook.stats.clone()
                        } else {
                            None
                        },
                        user: hook.user.clone(),
                        cancel: Some(cancel.clone()),
                        t1: None,
                        t2: None,
                    };
                    // `None` = 被取消（cancel 信号），`Some(Err)` = splice 本身失败。
                    // 取消必须直接返回：落回通用泵会让刚被关掉的连接重新开始传输。
                    let spliced = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => None,
                        r = splice::relay_pair(a, b, hook.stats.clone()) => Some(r),
                    };
                    match spliced {
                        Some(Ok((up, down))) => {
                            // 终值写回连接表条目（条目随守卫移除，但保持计数语义一致）
                            if let Some(rc) = &registered {
                                rc.up.store(up, Ordering::Relaxed);
                                rc.down.store(down, Ordering::Relaxed);
                            }
                            drop(splice_guard);
                            return (up + pre_up, down + pre_down);
                        }
                        None => {
                            drop(splice_guard);
                            return (pre_up, pre_down);
                        }
                        Some(Err(_)) => {
                            drop(splice_guard);
                            // 落回下方通用泵
                        }
                    }
                }
            }
        }
    }
    // 连接注册
    if let Some(u) = &hook.user {
        u.conn_open();
    }
    let registered = match (&hook.table, &hook.meta) {
        (Some(t), Some(m)) => {
            if let Some(s) = &hook.stats {
                s.conn_open();
            }
            let mut meta = m.clone();
            if meta.user.is_none() {
                if let Some(u) = &hook.user {
                    meta.user = Some(u.username.clone());
                }
            }
            Some(t.register(meta))
        }
        _ => None,
    };
    let (id, up, down) = match &registered {
        Some(rc) => (Some(rc.id), rc.up.clone(), rc.down.clone()),
        None => (
            None,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        ),
    };

    // 无 QoS 限速 / Brutal / 用户配额时，走单任务双向直通快速路径：
    // 两个方向在同一任务内推进，取消时一起释放。
    let has_qos = hook.limiter.is_some() || hook.user.is_some() || hook.brutal.is_some();
    if !has_qos {
        let cancel = registered
            .as_ref()
            .map(|rc| rc.cancel.clone())
            .unwrap_or_default();
        let guard = RelayGuard {
            table: hook.table.clone(),
            id,
            stats: if registered.is_some() {
                hook.stats.clone()
            } else {
                None
            },
            user: None,
            cancel: Some(cancel.clone()),
            t1: None,
            t2: None,
        };
        // Writes to the client are downloads, writes to the remote are uploads.
        let client = CountWrite {
            inner: &mut left,
            counter: &down,
            global: hook.stats.as_deref().map(|s| (s, true)),
        };
        let remote = CountWrite {
            inner: &mut right,
            counter: &up,
            global: hook.stats.as_deref().map(|s| (s, false)),
        };
        let (cr, cw) = tokio::io::split(client);
        let (rr, rw) = tokio::io::split(remote);
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = async {
                tokio::try_join!(adaptive_copy(cr, rw, false), adaptive_copy(rr, cw, true))
            } => {}
        }
        let up_bytes = up.load(Ordering::Relaxed);
        let down_bytes = down.load(Ordering::Relaxed);
        drop(guard);
        return (up_bytes, down_bytes);
    }

    let (lr, lw) = tokio::io::split(left);
    let (rr, rw) = tokio::io::split(right);

    let stats = hook.stats.clone();
    let up_bucket = hook
        .limiter
        .as_ref()
        .and_then(|l| l.up.clone())
        .or_else(|| {
            hook.user
                .as_ref()
                .and_then(|u| u.limiter.as_ref().and_then(|l| l.up.clone()))
        });

    let down_bucket = hook
        .limiter
        .as_ref()
        .and_then(|l| l.down.clone())
        .or_else(|| {
            hook.user
                .as_ref()
                .and_then(|u| u.limiter.as_ref().and_then(|l| l.down.clone()))
        });

    let brutal_pacer = hook
        .brutal
        .clone()
        .or_else(|| hook.user.as_ref().and_then(|u| u.brutal_pacer.clone()));

    let fused = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let cancel = registered
        .as_ref()
        .map(|rc| rc.cancel.clone())
        .unwrap_or_default();
    let t1: JoinHandle<()> = tokio::spawn(pump(
        lr,
        rw,
        up.clone(),
        stats.clone(),
        hook.user.clone(),
        up_bucket,
        brutal_pacer.clone(),
        fused.clone(),
        Dir::Up,
        cancel.clone(),
    ));
    let t2: JoinHandle<()> = tokio::spawn(pump(
        rr,
        lw,
        down.clone(),
        stats,
        hook.user.clone(),
        down_bucket,
        brutal_pacer,
        fused.clone(),
        Dir::Down,
        cancel.clone(),
    ));

    if let (Some(t), Some(id)) = (&hook.table, id) {
        t.attach_aborts(id, vec![t1.abort_handle(), t2.abort_handle()]);
    }

    let guard = RelayGuard {
        table: hook.table.clone(),
        id,
        stats: if registered.is_some() {
            hook.stats.clone()
        } else {
            None
        },
        user: hook.user.clone(),
        cancel: Some(cancel.clone()),
        t1: Some(t1.abort_handle()),
        t2: Some(t2.abort_handle()),
    };

    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = async { tokio::join!(t1, t2) } => {}
    }
    drop(guard);
    (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed))
}

/// 链读用的"探一眼"读：只 poll 一次。有数据带回 Data/EOF；
/// 没数据（Pending）转成 Empty 立即返回。绝不在手里攒着未送达数据时阻塞
/// 等下一块 —— 请求-响应式对端（发完 2 整块就停下来等回包）会因此死锁：
/// 本端攒着整块数据等第 3 块，对端攥着回包等本端送达。
async fn probe_read<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> Probe {
    poll_fn(|cx| {
        let mut rb = ReadBuf::new(buf);
        match Pin::new(&mut *r).poll_read(cx, &mut rb) {
            Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    Poll::Ready(Probe::Eof)
                } else {
                    Poll::Ready(Probe::Data(n))
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Probe::Eof),
            // Pending 已在 io 驱动注册了唤醒；这里直接交还控制权，先把已攒数据送达
            Poll::Pending => Poll::Ready(Probe::Empty),
        }
    })
    .await
}

enum Probe {
    Data(usize),
    Eof,
    Empty,
}

/// 拥有式泵：结束后关闭对端写侧。
///
/// syscall 形状（决定裸转发单核吞吐的关键）：
///   - 常规路径 = 1 次读 + 1 次写；读不满（交互式小包）绝不预读，尾延迟零代价。
///   - 读满整块说明发送方在持续灌数据 —— 用"探一眼"读继续链上收集，最多
///     [MAX_CHAIN] 块并成**一次** vectored 写：128KB 生意只需要 4 读 + 1 写。
///     链读收集不到更多（对端停顿）就立刻把已攒数据写出去，不持数据等待。
///   - 链块惰性租借：交互式连接全程只有主块，内存不变；块用完归还全局池。
#[allow(clippy::too_many_arguments)]
async fn pump<R, W>(
    mut r: R,
    mut w: W,
    counter: Arc<AtomicU64>,
    stats: Option<Arc<Stats>>,
    user: Option<Arc<UserAccount>>,
    limiter: Option<Arc<TokenBucket>>,
    brutal: Option<Arc<BrutalPacer>>,
    fused: Arc<std::sync::atomic::AtomicBool>,
    dir: Dir,
    cancel: CancelToken,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    const MAX_CHAIN: usize = 4;
    let mut bufs: Vec<vp_common::bufpool::PooledBuf> = Vec::with_capacity(MAX_CHAIN);
    let acquire = || {
        vp_common::budget::try_acquire(vp_common::ResourceKind::Tcp, vp_common::bufpool::BUF_SIZE)
    };
    let Some(initial) = acquire() else {
        cancel.cancel();
        return;
    };
    let mut permits = vec![initial];
    bufs.push(get_buf());
    let mut lens = [0usize; MAX_CHAIN];
    loop {
        if fused.load(Ordering::Relaxed) {
            break;
        }
        let mut eof = false;
        let mut count;
        match r.read(bufs[0].spare_mut()).await {
            Ok(0) => break,
            Ok(n) => {
                bufs[0].set_len(n);
                lens[0] = n;
                count = 1;
            }
            Err(_) => break,
        }
        // 持续灌数据时链读；链读一律"探一眼"（非阻塞）：
        // 有已就绪数据就追加，没有（Pending / EOF / 错误）带着已攒数据立即写出，绝不持数据阻塞
        while count < MAX_CHAIN && lens[count - 1] >= 2048 {
            if count == bufs.len() {
                let Some(extra) = acquire() else { break };
                permits.push(extra);
                bufs.push(get_buf());
            }
            match probe_read(&mut r, bufs[count].spare_mut()).await {
                Probe::Data(n) => {
                    bufs[count].set_len(n);
                    lens[count] = n;
                    count += 1;
                }
                Probe::Eof => {
                    eof = true;
                    break;
                }
                Probe::Empty => break,
            }
        }
        let total: usize = lens[..count].iter().sum();

        // Brutal 暴力恒速平滑发包调度（忽略丢包拥塞退避）
        if let Some(pacer) = &brutal {
            pacer.pace(total).await;
        }

        // QoS 限速流量整形
        if let Some(bucket) = &limiter {
            bucket.acquire(total).await;
        }

        // 用户配额熔断检查
        if let Some(u) = &user {
            if u.is_quota_exceeded() {
                tracing::warn!(user = %u.username, "用户配额已超限，熔断断开连接");
                fused.store(true, Ordering::Relaxed);
                break;
            }
        }

        let write_ok = {
            let mut ok = true;
            for b in &bufs[..count] {
                if w.write_all(b.as_slice()).await.is_err() {
                    ok = false;
                    break;
                }
            }
            if ok {
                let _ = w.flush().await;
            }
            ok
        };
        if !write_ok {
            break;
        }
        counter.fetch_add(total as u64, Ordering::Relaxed);
        if let Some(s) = &stats {
            match dir {
                Dir::Up => s.add_up(total as u64),
                Dir::Down => s.add_down(total as u64),
            }
        }
        if let Some(u) = &user {
            match dir {
                Dir::Up => u.add_up(total as u64),
                Dir::Down => u.add_down(total as u64),
            }
            if u.is_quota_exceeded() {
                tracing::warn!(user = %u.username, "传输期间用户配额耗尽，终止传输");
                fused.store(true, Ordering::Relaxed);
                break;
            }
        }
        if eof {
            break;
        }
    }
    // 传播半关闭
    let _ = w.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;
    use vp_common::bufpool::BUF_SIZE;

    #[tokio::test]
    async fn live_global_bytes_count_successful_writes_once() {
        // A tiny downstream buffer makes the relay read ahead. Only bytes
        // accepted by the other side count, even when the task is cancelled.
        for cancel in [false, true] {
            let stats = Arc::new(Stats::default());
            let (left, mut client) = duplex(4096);
            let (right, mut server) = duplex(64);
            let hook = RelayHook {
                stats: Some(stats.clone()),
                ..Default::default()
            };
            let task = tokio::spawn(relay(Box::new(left), Box::new(right), hook));
            client.write_all(&[1; 127]).await.unwrap();
            let mut buf = [0; 64];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(stats.snapshot().upload, 64);
            assert!(stats.idle_seconds().is_some());
            assert_eq!(stats.snapshot().download, 0);
            server.read_exact(&mut buf[..63]).await.unwrap();
            server.write_all(&[2; 17]).await.unwrap();
            client.read_exact(&mut buf[..17]).await.unwrap();
            let active = stats.snapshot();
            assert_eq!((active.upload, active.download), (127, 17));
            if cancel {
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                client.shutdown().await.unwrap();
                server.shutdown().await.unwrap();
                assert_eq!(task.await.unwrap(), (127, 17));
            }
            let final_stats = stats.snapshot();
            assert_eq!((final_stats.upload, final_stats.download), (127, 17));
        }
    }

    #[tokio::test]
    async fn relay_transfers_both_ways() {
        // left: (a1, a2)  right: (b1, b2)
        let (a1, mut a2) = duplex(4096);
        let (b1, mut b2) = duplex(4096);

        let handle = tokio::spawn(relay(Box::new(a1), Box::new(b1), RelayHook::default()));

        tokio::spawn(async move {
            a2.write_all(b"hello-right").await.unwrap();
            let mut buf = [0u8; 11];
            a2.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello-left!");
        });
        tokio::spawn(async move {
            b2.write_all(b"hello-left!").await.unwrap();
            let mut buf = [0u8; 11];
            b2.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello-right");
        });

        let (up, down) = handle.await.unwrap();
        assert_eq!(up, 11);
        assert_eq!(down, 11);
    }

    #[tokio::test]
    async fn half_close_propagates() {
        let (a1, mut a2) = duplex(4096);
        let (b1, mut b2) = duplex(4096);
        let handle = tokio::spawn(relay(Box::new(a1), Box::new(b1), RelayHook::default()));

        // 客户端写完即关
        a2.write_all(b"ping").await.unwrap();
        a2.shutdown().await.unwrap();

        let mut buf = [0u8; 4];
        b2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // 应收到 EOF（读到 0）
        let n = b2.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);
        // b2 也关闭后 relay 结束
        b2.shutdown().await.unwrap();
        let _ = handle.await.unwrap();
    }

    /// 走满预读+vectored 合并路径：一次性灌 2×BUF_SIZE+123 字节，收端逐字节校验。
    #[tokio::test]
    async fn bulk_transfer_through_readahead_path_is_byte_exact() {
        let (a1, mut a2) = tokio::io::duplex(64 * 1024);
        let (b1, mut b2) = tokio::io::duplex(64 * 1024);

        let handle = tokio::spawn(relay(Box::new(a1), Box::new(b1), RelayHook::default()));

        // 比整块预读路径多出一截尾巴（1 主块 + 1 预读块 + 123B），覆盖三条分支
        let total = BUF_SIZE * 2 + 123;
        let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        let expect_up = total as u64;

        let payload_tx = payload.clone();
        let writer = tokio::spawn(async move {
            a2.write_all(&payload_tx).await.unwrap();
            a2.shutdown().await.unwrap();
        });
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; total];
            b2.read_exact(&mut got).await.unwrap();
            // 读端在收满后关写侧，relay 的反方向泵才能收尾
            b2.shutdown().await.unwrap();
            got
        });
        writer.await.unwrap();
        let got = reader.await.unwrap();
        let (up, _down) = handle.await.unwrap();
        assert_eq!(got.len(), total);
        assert!(payload == got, "预读合并路径丢/错字节");
        assert_eq!(up, expect_up, "上行计数应等于全部字节（含预读块合并部分）");
    }

    #[tokio::test]
    async fn conn_table_integration() {
        let table = Arc::new(ConnTable::new());
        let stats = Arc::new(Stats::default());
        let meta = ConnMeta {
            id: 42,
            inbound: "mixed".into(),
            network: "tcp",
            host: "test.local".into(),
            dst_port: 80,
            src: None,
            process: None,
            user: None,
            rule: None,
            chain: None,
            start: 0,
        };
        let (a1, mut a2) = duplex(4096);
        let (b1, mut b2) = duplex(4096);
        let t = table.clone();
        let handle = tokio::spawn(async move {
            let h = RelayHook {
                table: Some(t),
                meta: Some(meta),
                stats: Some(stats.clone()),
                ..Default::default()
            };
            relay(Box::new(a1), Box::new(b1), h).await
        });

        a2.write_all(&[0u8; 100]).await.unwrap();
        let mut buf = [0u8; 100];
        b2.read_exact(&mut buf).await.unwrap();
        a2.shutdown().await.unwrap();
        b2.shutdown().await.unwrap();
        let (up, down) = handle.await.unwrap();
        assert_eq!(up, 100);
        assert_eq!(down, 0);
        assert!(table.is_empty());
    }

    /// 回归（GUI 三个流量统计页全 0 的根因）：无 QoS 快速路径此前只在连接结束时
    /// store 计数，而条目随即被 RelayGuard 删除 —— /connections 快照里 per-conn
    /// 流量恒为 0。现在写侧实时计数，连接存活期间就必须可见。
    #[tokio::test]
    async fn conn_counters_visible_while_connection_alive() {
        let table = Arc::new(ConnTable::new());
        let stats = Arc::new(Stats::default());
        let meta = ConnMeta {
            id: 7,
            inbound: "mixed".into(),
            network: "tcp",
            host: "live.local".into(),
            dst_port: 80,
            src: None,
            process: None,
            user: None,
            rule: None,
            chain: None,
            start: 0,
        };
        let (a1, mut a2) = duplex(4096);
        let (b1, mut b2) = duplex(4096);
        let t = table.clone();
        let handle = tokio::spawn(async move {
            let h = RelayHook {
                table: Some(t),
                meta: Some(meta),
                stats: Some(stats.clone()),
                ..Default::default()
            };
            relay(Box::new(a1), Box::new(b1), h).await
        });

        a2.write_all(&[0u8; 100]).await.unwrap();
        let mut buf = [0u8; 100];
        b2.read_exact(&mut buf).await.unwrap();

        // 连接仍然存活（两端都未关闭）：per-conn 计数必须已经可见
        let snap = table.list();
        assert_eq!(snap.len(), 1, "连接存活期间连接表应有且仅有这一条");
        assert!(
            snap[0].upload >= 100,
            "连接存活期间 per-conn 上行应实时可见，实际 {}",
            snap[0].upload
        );

        a2.shutdown().await.unwrap();
        drop(b2);
        let (up, down) = handle.await.unwrap();
        assert_eq!(up, 100);
        assert_eq!(down, 0);
        assert!(table.is_empty());
    }

    /// 回归：`close_all()` 之后转发任务必须真正退出，不能出现
    /// "连接表已清空但仍在继续传输"的幽灵连接。
    ///
    /// 覆盖两条快速路径：无 QoS 的 `copy_bidirectional_with_sizes` 与
    /// 有 QoS 的双泵；两者都只靠取消信号退出，没有可中止的独立泵任务。
    #[tokio::test]
    async fn close_all_stops_fast_path_relay() {
        for qos in [false, true] {
            let table = Arc::new(ConnTable::new());
            let stats = Arc::new(Stats::default());
            let meta = ConnMeta {
                id: 11,
                inbound: "tun".into(),
                network: "tcp",
                host: "unreachable.invalid".into(),
                dst_port: 443,
                src: None,
                process: None,
                user: None,
                rule: None,
                chain: None,
                start: 0,
            };
            let (a1, mut a2) = duplex(4096);
            let (b1, mut b2) = duplex(4096);
            let t = table.clone();
            let hook = RelayHook {
                table: Some(t),
                meta: Some(meta),
                stats: Some(stats.clone()),
                limiter: qos
                    .then(|| Arc::new(BandwidthLimiter::from_bytes_per_sec(Some(1e9), Some(1e9)))),
                ..Default::default()
            };
            let handle = tokio::spawn(async move { relay(Box::new(a1), Box::new(b1), hook).await });

            // 先让转发真正跑起来并建立连接表条目
            a2.write_all(&[7u8; 32]).await.unwrap();
            let mut buf = [0u8; 32];
            b2.read_exact(&mut buf).await.unwrap();
            assert_eq!(table.len(), 1, "转发期间应有连接表条目");

            let closed = table.close_all();
            assert_eq!(closed, 1);
            assert!(table.is_empty());

            // 转发任务必须结束：不关闭任何一端也应自行退出
            tokio::time::timeout(std::time::Duration::from_secs(5), handle)
                .await
                .expect("close_all 后转发任务仍在运行")
                .expect("relay 任务异常");
            assert!(stats.snapshot().connections == 0, "连接统计应已回收");

            // 关闭后对端不再收到任何数据（无残留转发）
            let sent = a2.write_all(&[9u8; 16]).await;
            let after =
                tokio::time::timeout(std::time::Duration::from_millis(200), b2.read(&mut buf))
                    .await;
            assert!(
                sent.is_err() || matches!(after, Ok(Ok(0)) | Err(_)),
                "关闭后不应再有字节被转发"
            );
        }
    }

    /// 回归：载荷恰好是 BUF_SIZE 整数倍且发端不关闭连接（请求-响应模式）。
    /// 旧链读会攒满 2 整块后继续阻塞等第 3 块，数据被扣住不送达 —— 死锁。
    #[tokio::test]
    async fn readahead_never_holds_data_hostage_on_exact_multiple() {
        let (a1, mut a2) = duplex(BUF_SIZE * 2);
        let (b1, mut b2) = duplex(BUF_SIZE * 2);
        let handle = tokio::spawn(relay(Box::new(a1), Box::new(b1), RelayHook::default()));

        let payload = vec![0x7u8; BUF_SIZE * 2];
        // 中继对端：整块回声，回完继续读（不关闭）
        tokio::spawn(async move {
            let mut buf = vec![0u8; BUF_SIZE];
            loop {
                let n = b2.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                b2.write_all(&buf[..n]).await.unwrap();
            }
        });

        // 发端：写 2 整块后不 shutdown，直接等回程 —— 对端处于"等回包"状态
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            a2.write_all(&payload).await.unwrap();
            let mut back = vec![0u8; payload.len()];
            a2.read_exact(&mut back).await.unwrap();
            assert_eq!(back, payload);
            let _ = done_tx.send(());
        });

        tokio::time::timeout(std::time::Duration::from_secs(10), done_rx)
            .await
            .expect("整块倍数载荷 + 不关闭连接时不得死锁")
            .unwrap();
        let _ = handle.await.unwrap();
    }

    /// 裸 TcpStream 直连 relay：Linux 自动命中 splice 零拷贝路径，其他平台走通用泵。
    /// 真实回环 TCP，双向 512KB + 半关闭传播，两端字节数必须精确对账。
    #[tokio::test]
    async fn relay_over_raw_sockets_transfers_both_ways() {
        let lis_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lis_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cli = tokio::net::TcpStream::connect(lis_a.local_addr().unwrap())
            .await
            .unwrap();
        let (a, _) = lis_a.accept().await.unwrap();
        let echo_conn = tokio::net::TcpStream::connect(lis_b.local_addr().unwrap())
            .await
            .unwrap();
        let (b, _) = lis_b.accept().await.unwrap();

        // echo 端：读多少回多少，EOF 结束
        tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(echo_conn);
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let handle = tokio::spawn(relay(Box::new(a), Box::new(b), RelayHook::default()));

        const N: usize = 512 * 1024;
        let payload = vec![0x5au8; N];
        let mut c = cli;
        c.write_all(&payload).await.unwrap();
        c.shutdown().await.unwrap();
        let mut back = vec![0u8; N];
        c.read_exact(&mut back).await.unwrap();
        assert_eq!(back, payload, "回程数据必须逐字节一致");

        let (up, down) = handle.await.unwrap();
        assert_eq!(up, N as u64, "上行字节数不符");
        assert_eq!(down, N as u64, "下行字节数不符");
    }

    #[tokio::test]
    async fn user_quota_and_rate_limit_integration() {
        let user = Arc::new(UserAccount::new(
            "tester",
            "pwd123",
            Some(200), // 配额只有 200 字节
            Some(Arc::new(BandwidthLimiter::from_mbps(Some(10), Some(10)))),
        ));
        let (a1, mut a2) = duplex(4096);
        let (b1, mut b2) = duplex(4096);
        let hook = RelayHook {
            user: Some(user.clone()),
            ..Default::default()
        };
        let handle = tokio::spawn(relay(Box::new(a1), Box::new(b1), hook));

        // 尝试发送 500 字节（超过 200 字节配额）
        tokio::spawn(async move {
            let _ = a2.write_all(&[1u8; 500]).await;
        });

        // 接收端读取数据
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            match b2.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        drop(b2);
        let _ = handle.await.unwrap();

        // 验证用户配额熔断生效，连接被断开，且计数已记录
        assert!(user.is_quota_exceeded());
        assert!(user.upload.load(Ordering::Relaxed) >= 200);
    }
}
