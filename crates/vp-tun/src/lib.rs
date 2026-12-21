//! vp-tun：TUN 透明代理。
//!
//! 数据面：
//! ```text
//! 应用 ──IP 包──▶ TUN 设备 ──▶ ipstack 用户态栈
//!                                ├─ TCP ──▶ router.pick → Outbound.connect_stream
//!                                ├─ UDP ──▶ router.pick → Outbound.connect_packet
//!                                └─ UDP:53 ──▶ 内置应答（fake-ip 劫持）
//! fake-ip 还原：连接目标为 fake-ip 段时反查域名，以域名发起会话
//! ```

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ipstack::{IpNumber, IpStack, IpStackConfig, IpStackStream};
use tracing::{debug, info, warn};

use vp_common::{Error, Result};
use vp_core::inbound::InboundCtx;
use vp_core::session::Session;
use vp_core::stream::UdpPacket;
use vp_dns::{FakeIpPool, Resolver};

pub mod auto_route;
pub mod ebpf;
pub mod port_redirect;
pub mod wintun_installer;

pub use ebpf::{EbpfBypassManager, EbpfEnvironmentProbe, EbpfSupportLevel};

#[derive(Clone)]
pub struct TunConfig {
    /// TUN 接口地址（如 198.18.0.1）
    pub address: IpAddr,
    pub netmask: IpAddr,
    pub mtu: u16,
    /// fake-ip 池网段
    pub fake_ip_range: String,
    /// Fake-IP 全局开关（订阅/客户端 `dns.enhanced-mode: fake-ip`）。
    ///
    /// Android 上 TUN 始终启用，但用户可以在 App 里关闭 Fake-IP；此时 DNS 应答
    /// 必须返回真实解析结果，不能因为 TUN 存在就继续分配虚拟 IP。
    pub fake_ip_enabled: bool,
    pub dns_hijack: bool,
    /// 移动端 (Android VpnService / iOS) 注入的文件描述符
    pub fd: Option<i32>,
    /// Windows Wintun 环形缓冲区容量（字节，必须为 2 的幂，范围 128KB ~ 64MB，默认 4MB: 0x400000）
    pub ring_capacity: Option<u32>,
}

impl Default for TunConfig {
    fn default() -> Self {
        TunConfig {
            address: "198.18.0.1".parse().unwrap(),
            netmask: "255.255.0.0".parse().unwrap(),
            mtu: 1500,
            fake_ip_range: "198.18.0.0/16".into(),
            fake_ip_enabled: true,
            dns_hijack: true,
            fd: None,
            ring_capacity: None,
        }
    }
}

/// TUN 数据面健康状态。
///
/// 数据面任务异常退出（设备 fd 失效、ipstack 永久失败等）时更新这份状态：
/// 宿主与 `GET /configs` 能看到真实运行情况，监督任务据此重启数据面，
/// 而不是只打一条告警日志后静默断流。
#[derive(Debug, Clone, Default)]
pub struct TunHealth {
    pub running: bool,
    /// 最近一次异常退出的原因；正常停止时为 None
    pub error: Option<String>,
    /// 累计异常退出次数
    pub failures: u32,
}

impl TunHealth {
    fn mark_running(&mut self) {
        self.running = true;
        self.error = None;
    }

    fn mark_failed(&mut self, reason: String) {
        self.running = false;
        self.failures = self.failures.saturating_add(1);
        self.error = Some(reason);
    }

    fn mark_stopped(&mut self) {
        self.running = false;
    }
}

/// 数据面任务与外部观察者共享的健康状态。
pub type SharedTunHealth = Arc<std::sync::Mutex<TunHealth>>;

pub fn new_tun_health() -> SharedTunHealth {
    Arc::new(std::sync::Mutex::new(TunHealth {
        running: true,
        ..Default::default()
    }))
}

pub struct TunInbound {
    cfg: TunConfig,
    tag: Arc<str>,
    pool: Option<Arc<FakeIpPool>>,
    resolver: Option<Arc<Resolver>>,
    fake_ip_filter: Vec<String>,
    ipv6: bool,
    /// 热重载后 DNS 上游/hosts/过滤名单/ipv6 都要跟着换。存活期间一直读这份
    /// 实时句柄，而不是启动时那份快照 —— 否则 DNS 设置热重载后 TUN 仍用旧值。
    dns_handle: Option<Arc<vp_dns::DnsRuntimeHandle>>,
    health: SharedTunHealth,
}

impl TunInbound {
    pub fn new(cfg: TunConfig, tag: &str) -> Self {
        TunInbound {
            cfg,
            tag: tag.into(),
            pool: None,
            resolver: None,
            fake_ip_filter: Vec::new(),
            ipv6: false,
            dns_handle: None,
            health: new_tun_health(),
        }
    }

    /// 共享的数据面健康状态（由宿主/监督任务读取）
    pub fn health(&self) -> SharedTunHealth {
        self.health.clone()
    }

    pub fn with_dns(
        mut self,
        pool: Arc<FakeIpPool>,
        resolver: Arc<Resolver>,
        fake_ip_filter: Vec<String>,
        ipv6: bool,
    ) -> Self {
        self.pool = Some(pool);
        self.resolver = Some(resolver);
        self.fake_ip_filter = fake_ip_filter;
        self.ipv6 = ipv6;
        self
    }

    pub fn new_with_fd(cfg: TunConfig, tag: &str, fd: i32) -> Self {
        let mut cfg = cfg;
        cfg.fd = Some(fd);
        TunInbound {
            cfg,
            tag: tag.into(),
            pool: None,
            resolver: None,
            fake_ip_filter: Vec::new(),
            ipv6: false,
            dns_handle: None,
            health: new_tun_health(),
        }
    }

    /// 绑定可热替换的 DNS 运行时句柄：DNS 热重载后数据面立即读到新配置。
    pub fn with_dns_handle(mut self, handle: Arc<vp_dns::DnsRuntimeHandle>) -> Self {
        self.dns_handle = Some(handle);
        self
    }
}

#[async_trait::async_trait]
impl vp_core::Inbound for TunInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(self: Arc<Self>, ctx: InboundCtx) -> Result<u16> {
        self.start_with_handle(ctx).await?;
        // TUN 无监听端口
        Ok(0)
    }
}

impl TunInbound {
    /// 启动 TUN 数据面并返回任务句柄。
    /// 与 trait `start` 的区别：设备创建失败会同步返回 Err（热重载路径据此
    /// 向控制端上报失败），且任务句柄可被 abort —— TUN 热停用就靠它。
    pub async fn start_with_handle(
        self: Arc<Self>,
        ctx: InboundCtx,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let tag = self.tag.clone();
        let cfg = self.cfg.clone();
        let dev = create_tun_device(&cfg).await?;
        let pool = match &self.pool {
            Some(p) => p.clone(),
            None => Arc::new(FakeIpPool::new(&cfg.fake_ip_range).ok_or_else(|| {
                Error::Config(format!("fake-ip 网段非法: {}", cfg.fake_ip_range))
            })?),
        };
        let resolver = match &self.resolver {
            Some(r) => r.clone(),
            None => Arc::new(Resolver::system()),
        };
        let filter = Arc::new(self.fake_ip_filter.clone());
        let ipv6 = self.ipv6;
        let dns_handle = self.dns_handle.clone();
        info!(
            "TUN 已启动: {} mtu={} fakeip={}",
            cfg.address, cfg.mtu, cfg.fake_ip_range
        );
        let health = self.health.clone();
        health.lock().unwrap().mark_running();
        Ok(tokio::spawn(async move {
            // 数据面异常退出必须留下可观测的痕迹：只打一条 warn 再无人知晓，
            // 表现为"VPN 显示已连接但全部流量不通"。
            let outcome =
                run_with_device(cfg, tag, ctx, pool, resolver, filter, ipv6, dns_handle, dev).await;
            match outcome {
                Ok(()) => health.lock().unwrap().mark_stopped(),
                Err(e) => {
                    warn!("TUN 数据面异常退出: {e}");
                    health.lock().unwrap().mark_failed(e.to_string());
                }
            }
        }))
    }
}

/// 创建 TUN 设备（fd 注入 / Wintun / tun crate 三路），失败即报错不吞。
async fn create_tun_device(cfg: &TunConfig) -> Result<Box<dyn vp_core::ProxyStream>> {
    if let Some(fd) = cfg.fd {
        #[cfg(unix)]
        {
            // dup() 复制一份 fd 交给 tun::AsyncDevice 托管释放：
            // 宿主始终保留原始 tun_fd 的所有权（启动失败或 vp_stop 后由宿主自行 close，不会二次关闭或泄漏）。
            let dup_fd = unsafe { libc::dup(fd) };
            if dup_fd < 0 {
                return Err(Error::Io(std::io::Error::last_os_error()));
            }
            let mut tcfg = tun::Configuration::default();
            tcfg.raw_fd(dup_fd);
            tcfg.close_fd_on_drop(true);
            tcfg.mtu(cfg.mtu);
            match cfg.address {
                IpAddr::V4(v4) => {
                    tcfg.address(v4);
                    if let IpAddr::V4(mask) = cfg.netmask {
                        tcfg.netmask(mask);
                    }
                }
                IpAddr::V6(v6) => {
                    tcfg.address(v6);
                }
            }
            info!(
                "TUN 移动端模式（外部 FD={fd} -> dup={dup_fd}，基于 epoll 纯异步非阻塞事件驱动）: fakeip={}",
                cfg.fake_ip_range
            );
            let dev = tun::create_as_async(&tcfg).map_err(|e| {
                unsafe { libc::close(dup_fd) };
                Error::Other(format!("从外部 FD 创建 TUN 异步设备失败: {e}"))
            })?;
            return Ok(Box::new(vp_core::stream::Opaque(dev)));
        }
        #[cfg(not(unix))]
        {
            let _ = fd;
            return Err(Error::Unsupported(
                "外部 FD 注入仅在 Unix/移动端系统支持".into(),
            ));
        }
    }

    let mut tcfg = tun::Configuration::default();
    match cfg.address {
        IpAddr::V4(v4) => {
            tcfg.address(v4);
            if let IpAddr::V4(mask) = cfg.netmask {
                tcfg.netmask(mask);
            }
        }
        IpAddr::V6(v6) => {
            tcfg.address(v6);
        }
    }
    tcfg.tun_name("vpcore-tun");
    tcfg.mtu(cfg.mtu);
    tcfg.up();

    #[cfg(windows)]
    {
        // 关键根治：向 Wintun 注入专用虚拟 DNS 地址（例如 198.18.0.2），
        // 绝对不能设为虚拟网卡自身的本地单播 IP (198.18.0.1)！
        // 否则 Windows 内核网络栈会判定为本机 loopback 自发自收，完全绕过 Wintun 驱动与 ipstack，
        // 导致整机所有 DNS 请求被静默丢弃（找不到域名/断网）。
        let dns_server = match cfg.address {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                IpAddr::V4(std::net::Ipv4Addr::from(n + 1))
            }
            IpAddr::V6(v6) => {
                let mut octets = v6.octets();
                octets[15] = octets[15].wrapping_add(1);
                IpAddr::V6(std::net::Ipv6Addr::from(octets))
            }
        };
        match wintun_installer::windows::ensure_wintun_dll() {
            Ok(dll_path) => {
                info!("Windows TUN 加载 Wintun 驱动: {}", dll_path.display());
                tcfg.platform_config(move |p| {
                    p.wintun_file(dll_path);
                    // 关键修复：给 vpcore-tun 指定一个固定的确定性 GUID（避免 Windows 每次生成随机 GUID 导致序号递增）
                    // 例如固定为 "vpcoretun0000001" 对应的静态 u128：
                    p.device_guid(0x7670636f_7265_7475_6e30_303030303031_u128);
                    // 关键修复：向 Wintun 注入非本地单播的虚拟 DNS 服务器地址
                    p.dns_servers(&[dns_server]);
                });
            }
            Err(e) => {
                warn!("Wintun 驱动准备提示: {e}");
            }
        }
        // 关键修复：赋予最低跃点数（Metric: 0），让操作系统优选该虚拟网卡处理流量与 DNS
        tcfg.metric(0);
        // 关键内存优化：Wintun 驱动默认分配 64MB (MAX_RING_CAPACITY) 发送环与接收环，
        // 映射后直接占用 128MB+ 物理工作集。
        // 将其调整为 4MB (0x400000) 即可支撑万兆吞吐，同时直接降低约 120MB 常驻内存！
        let cap = cfg.ring_capacity.unwrap_or(0x400000);
        tcfg.ring_capacity(cap);
    }

    let dev = tun::create_as_async(&tcfg)
        .map_err(|e| Error::Other(format!("创建 TUN 设备失败（需要管理员权限）: {e}")))?;
    Ok(Box::new(vp_core::stream::Opaque(dev)))
}

// ipstack only selects successful reads. Signal EOF and device errors to
// the owner as well, so a broken fd cannot leave accept() waiting forever.
struct WatchedTun<D> {
    dev: D,
    failed: Option<tokio::sync::oneshot::Sender<String>>,
}

impl<D: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WatchedTun<D> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let this = self.get_mut();
        let before = buf.remaining();
        let result = std::pin::Pin::new(&mut this.dev).poll_read(cx, buf);
        let reason = match &result {
            Poll::Ready(Ok(())) if before > 0 && before == buf.remaining() => "TUN EOF".into(),
            Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Err(e)) => format!("TUN read: {e}"),
            _ => return result,
        };
        if let Some(tx) = this.failed.take() {
            let _ = tx.send(reason);
        }
        Poll::Pending
    }
}

impl<D: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WatchedTun<D> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().dev).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().dev).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().dev).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
/// TUN DNS 应答用的实时配置来源：有热替换句柄时每次查询都读最新快照，
/// 没有时退回启动时的固定快照（单测与旧路径）。
#[derive(Clone)]
enum LiveDns {
    Handle(Arc<vp_dns::DnsRuntimeHandle>),
    Fixed {
        resolver: Arc<Resolver>,
        filter: Arc<Vec<String>>,
        ipv6: bool,
    },
}

impl LiveDns {
    fn pool_for_flow(&self, fallback: &Arc<FakeIpPool>, enabled: bool) -> (Arc<FakeIpPool>, bool) {
        match self {
            Self::Handle(handle) => match handle.snapshot().fake_ip {
                Some(pool) => (pool, true),
                None => (fallback.clone(), false),
            },
            Self::Fixed { .. } => (fallback.clone(), enabled),
        }
    }

    /// (resolver, fake-ip 过滤名单, ipv6, Fake-IP 是否开启)
    ///
    /// 句柄快照里 `fake_ip` 为 None 就是用户关掉 Fake-IP：热重载 swap 之后
    /// 数据面立刻按"不要虚拟 IP"处理，不必重建 TUN。
    fn snapshot(&self, startup_fake_ip: bool) -> (Arc<Resolver>, Arc<Vec<String>>, bool, bool) {
        match self {
            LiveDns::Handle(handle) => {
                let cfg = handle.snapshot();
                (
                    cfg.resolver,
                    cfg.fake_ip_filter,
                    cfg.ipv6,
                    cfg.fake_ip.is_some(),
                )
            }
            LiveDns::Fixed {
                resolver,
                filter,
                ipv6,
            } => (resolver.clone(), filter.clone(), *ipv6, startup_fake_ip),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_with_device<D>(
    cfg: TunConfig,
    tag: Arc<str>,
    ctx: InboundCtx,
    pool: Arc<FakeIpPool>,
    resolver: Arc<Resolver>,
    filter: Arc<Vec<String>>,
    ipv6: bool,
    dns_handle: Option<Arc<vp_dns::DnsRuntimeHandle>>,
    dev: D,
) -> Result<()>
where
    D: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let dns = DnsGate::new(DNS_LIMIT.load(std::sync::atomic::Ordering::Relaxed));
    let mut stack_cfg = IpStackConfig::default();
    stack_cfg
        .mtu(cfg.mtu)
        .map_err(|e| Error::Config(format!("MTU 非法: {e}")))?;
    stack_cfg.packet_information(false);
    // Charge the configured read and unacked windows for the lifetime of each flow.
    let bounded = vp_common::budget::total() != 0;
    let mut tcp_cfg = ipstack::TcpConfig::default();
    tcp_cfg.read_buffer_size = if bounded { 64 * 1024 } else { 256 * 1024 };
    tcp_cfg.max_unacked_bytes = if bounded { 192 * 1024 } else { 1024 * 1024 };
    let window_bytes = tcp_cfg.read_buffer_size + tcp_cfg.max_unacked_bytes as usize;
    stack_cfg.with_tcp_config(tcp_cfg);
    let (tx, mut failure) = tokio::sync::oneshot::channel();
    let mut stack = IpStack::new(
        stack_cfg,
        WatchedTun {
            dev,
            failed: Some(tx),
        },
    );
    let live_dns = match dns_handle {
        Some(handle) => LiveDns::Handle(handle),
        None => LiveDns::Fixed {
            resolver,
            filter,
            ipv6,
        },
    };

    loop {
        let stream = tokio::select! {
            reason = &mut failure => {
                return Err(Error::Other(reason.unwrap_or_else(|_| "TUN driver stopped".into())));
            }
            // ipstack 1.0.1 returns AcceptError only when its channel is closed.
            stream = stack.accept() => stream.map_err(|e| Error::Other(format!("TUN accept: {e}")))?,
        };
        let ctx = ctx.clone();
        let tag = tag.clone();
        let pool = pool.clone();
        let dns = dns.clone();
        let live_dns = live_dns.clone();
        let dns_hijack = cfg.dns_hijack;
        let (pool, fake_ip_enabled) = live_dns.pool_for_flow(&pool, cfg.fake_ip_enabled);
        tokio::spawn(async move {
            match stream {
                IpStackStream::Tcp(tcp) => {
                    let Some(_window) =
                        vp_common::budget::try_acquire(vp_common::ResourceKind::Tcp, window_bytes)
                    else {
                        return;
                    };
                    let dst_ip = tcp.peer_addr().ip();
                    let dst_port = tcp.peer_addr().port();
                    // Fake-IP 关闭时不反查：池可能还被独立 DNS 或旧映射占用，
                    // 但此刻用户的设置是"不要虚拟 IP"。
                    let fake_domain = fake_ip_enabled.then(|| pool.reverse(dst_ip)).flatten();
                    let dst = match &fake_domain {
                        Some(d) => vp_common::DstAddr::new(d.clone(), dst_port),
                        None => vp_common::DstAddr::ip(dst_ip, dst_port),
                    };
                    debug!("tun tcp {:?} -> {dst}", tcp.local_addr());
                    let src = Some(tcp.local_addr());
                    let sess = Session::new_tcp(tag.clone(), src, dst.clone());
                    dispatch_tcp(&ctx, sess, Box::new(vp_core::stream::Opaque(tcp))).await;
                }
                IpStackStream::Udp(udp) => {
                    let dst_ip = udp.peer_addr().ip();
                    let dst_port = udp.peer_addr().port();
                    if dns_hijack && dst_port == 53 {
                        handle_dns(udp, dns, pool, live_dns, fake_ip_enabled).await;
                        return;
                    }
                    let fake_domain = fake_ip_enabled.then(|| pool.reverse(dst_ip)).flatten();
                    let dst = match &fake_domain {
                        Some(d) => vp_common::DstAddr::new(d.clone(), dst_port),
                        None => vp_common::DstAddr::ip(dst_ip, dst_port),
                    };
                    debug!("tun udp {:?} -> {dst}", udp.local_addr());
                    let src = Some(udp.local_addr());
                    let sess = Session::new_udp(tag.clone(), src, dst.clone());
                    if let Err(e) = dispatch_udp(&ctx, sess, udp).await {
                        debug!("tun udp 分发失败: {e}");
                    }
                }
                IpStackStream::UnknownTransport(u) => {
                    if u.ip_protocol() == IpNumber::ICMP {
                        if let Ok((hdr, payload)) =
                            etherparse::Icmpv4Header::from_slice(u.payload())
                        {
                            if let etherparse::Icmpv4Type::EchoRequest(echo) = hdr.icmp_type {
                                let mut resp = etherparse::Icmpv4Header::new(
                                    etherparse::Icmpv4Type::EchoReply(echo),
                                );
                                resp.update_checksum(payload);
                                let mut out = resp.to_bytes().to_vec();
                                out.extend_from_slice(payload);
                                let _ = u.send(out);
                            }
                        }
                    }
                }
                IpStackStream::UnknownNetwork(_) => {}
            }
        });
    }
}

async fn dispatch_tcp(
    ctx: &InboundCtx,
    mut sess: Session,
    mut client: Box<dyn vp_core::ProxyStream>,
) {
    // 进程归属反查（仅当规则集包含进程匹配规则时才触发系统查询）
    if sess.process.is_none() && ctx.router.needs_process() {
        if let Some(src) = sess.src {
            let p = tokio::task::spawn_blocking(move || vp_rule::process::find_process_name(src))
                .await
                .ok()
                .flatten();
            if let Some(p) = p {
                sess.process = Some(Arc::from(p));
            }
        }
    }

    // 协议嗅探优化：对常见 Web 端口纯 IP 目标窥探首包 SNI / HTTP Host。
    // 每次连接都自己嗅探：共享 IP 场景下复用别的连接嗅到的域名会分错流。
    if matches!(sess.dst.host, vp_common::Host::Ip(_))
        && vp_core::sniff::is_sniffable_port(sess.dst.port)
    {
        let vp_common::Host::Ip(dst_ip) = sess.dst.host else {
            unreachable!("外层 if 已保证 Ip 分支");
        };
        let (domain, from_cache, peeked) =
            vp_core::sniff::sniff_tcp_stream_cached(client, dst_ip, sess.dst.port).await;
        client = peeked;
        if let Some(domain) = domain {
            if from_cache {
                debug!("tun sniff: 缓存兜底 {} -> {}", sess.dst, domain);
            } else {
                debug!("tun sniff: 嗅探到真实域名 {} -> {}", sess.dst, domain);
            }
            sess.dst.host = vp_common::Host::Domain(domain);
        }
    }

    let res = ctx.router.pick(&sess).await;
    let rule_tag = res
        .rule
        .as_ref()
        .map(|r| r.rule.as_str())
        .unwrap_or("Match()");
    let chain_tag = if res.outbound.name() != res.via.as_ref() {
        format!("{}[{}]", res.via, res.outbound.name())
    } else {
        res.outbound.name().to_string()
    };
    let src_str = sess
        .src
        .map(|s| s.to_string())
        .unwrap_or_else(|| "tun".into());
    tracing::info!(
        "[TCP] {} --> {} match {} using {}",
        src_str,
        sess.dst,
        rule_tag,
        chain_tag
    );
    let meta = vp_core::ConnMeta {
        id: sess.id,
        inbound: sess.inbound.clone(),
        network: "tcp",
        host: sess.dst.host.to_string(),
        dst_port: sess.dst.port,
        src: sess.src.map(|s| s.to_string()),
        process: sess.process.clone(),
        user: None,
        rule: res
            .rule
            .as_ref()
            .map(|r| format!("{} => {}", r.rule, r.target)),
        chain: Some(res.via.clone()),
        start: vp_common::now_millis(),
    };
    match res.outbound.connect_stream(&sess, &sess.dst).await {
        Ok(remote) => {
            let hook = vp_core::RelayHook {
                table: Some(ctx.conns.clone()),
                meta: Some(meta),
                stats: Some(ctx.stats.clone()),
                ..Default::default()
            };
            let _ = vp_core::relay(client, remote, hook).await;
        }
        Err(e) => {
            tracing::warn!("[TCP] {} 出站 {} 失败: {e}", sess.dst, res.outbound.name());
        }
    }
}

/// TUN UDP：ipstack 的 UdpStream 面向单目标且实现 AsyncRead/AsyncWrite（流式）。
/// 与 PacketConn（收发带地址）桥接：同任务内 select 双泵。
async fn dispatch_udp(
    ctx: &InboundCtx,
    mut sess: Session,
    mut udp: ipstack::IpStackUdpStream,
) -> Result<()> {
    use tokio::io::AsyncReadExt;

    let mut upload = vp_common::get_udp_buf()
        .ok_or_else(|| Error::Other("TUN UDP buffer budget exhausted".into()))?;
    let up_buf = upload.buf_mut();
    let mut first_n: Option<usize> = None;

    // 若目标为纯 IP 且是常见 QUIC 端口，先读首包并尝试解密提取 QUIC Initial SNI。
    // 与 TCP 一致：本次嗅探结果永远优先，缓存只在本次拿不到域名时兜底，
    // 且缓存按 UDP 独立存放，不与同一端口上的 TCP 结论串用。
    if matches!(sess.dst.host, vp_common::Host::Ip(_))
        && matches!(sess.dst.port, 443 | 8443 | 2053 | 2083 | 2087 | 2096)
    {
        let vp_common::Host::Ip(dst_ip) = sess.dst.host else {
            unreachable!("外层 if 已保证 Ip 分支");
        };
        let mut domain = None;
        if let Ok(Ok(n)) =
            tokio::time::timeout(std::time::Duration::from_millis(50), udp.read(up_buf)).await
        {
            if n == 0 {
                return Ok(());
            }
            first_n = Some(n);
            domain = vp_core::sniff::sniff_quic_sni(&up_buf[..n]);
            if let Some(d) = &domain {
                debug!("tun quic sniff: 嗅探到真实域名 {} -> {}", sess.dst, d);
                vp_core::sniff::sniff_cache_put(
                    vp_core::SniffProto::Udp,
                    dst_ip,
                    sess.dst.port,
                    d.clone(),
                );
            }
        }
        if let Some(domain) = domain {
            sess.dst.host = vp_common::Host::Domain(domain);
        }
    }

    let res = ctx.router.pick(&sess).await;
    let rule_tag = res
        .rule
        .as_ref()
        .map(|r| r.rule.as_str())
        .unwrap_or("Match()");
    let chain_tag = if res.outbound.name() != res.via.as_ref() {
        format!("{}[{}]", res.via, res.outbound.name())
    } else {
        res.outbound.name().to_string()
    };
    let src_str = sess
        .src
        .map(|s| s.to_string())
        .unwrap_or_else(|| "tun".into());
    tracing::info!(
        "[UDP] {} --> {} match {} using {}",
        src_str,
        sess.dst,
        rule_tag,
        chain_tag
    );
    if !res.outbound.support_udp() {
        return Err(Error::Unsupported(format!(
            "出站 {} 无 UDP",
            res.outbound.name()
        )));
    }
    let mut conn = res.outbound.connect_packet(&sess, &sess.dst).await?;
    // UDP 会话入表 + 实时记账：此前 UDP 流量既不进连接表也不进全局统计，
    // QUIC/HTTP3 时代 UDP 占比极高，GUI 三个流量统计页会整体漏计
    let meta = vp_core::ConnMeta {
        id: sess.id,
        inbound: sess.inbound.clone(),
        network: "udp",
        host: sess.dst.host.to_string(),
        dst_port: sess.dst.port,
        src: sess.src.map(|s| s.to_string()),
        process: sess.process.clone(),
        user: None,
        rule: res
            .rule
            .as_ref()
            .map(|r| format!("{} => {}", r.rule, r.target)),
        chain: Some(res.via.clone()),
        start: vp_common::now_millis(),
    };
    let rc = ctx.conns.register(meta);
    let dst_addr: SocketAddr = match &sess.dst.host {
        vp_common::Host::Ip(ip) => SocketAddr::new(*ip, sess.dst.port),
        vp_common::Host::Domain(_) => SocketAddr::new(udp.peer_addr().ip(), sess.dst.port),
    };
    // Cancel the entire session, including the first send and blocked writes.
    let cancel = rc.cancel.clone();
    let forward = async {
        if let Some(n) = first_n {
            let pkt = UdpPacket {
                src: dst_addr,
                dst: dst_addr,
                data: up_buf[..n].to_vec().into(),
            };
            if conn.send(&pkt).await.is_err() {
                return;
            }
            rc.up
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
            ctx.stats.add_up(n as u64);
        }
        enum Event {
            Up(std::io::Result<usize>),
            Down(Result<UdpPacket>),
        }
        let mut prefer_up = first_n.is_none();
        loop {
            let idle = tokio::time::sleep(std::time::Duration::from_secs(60));
            let event = if prefer_up {
                tokio::select! {
                    biased;
                    _ = idle => break,
                    up = udp.read(up_buf) => Event::Up(up),
                    down = conn.recv() => Event::Down(down),
                }
            } else {
                tokio::select! {
                    biased;
                    _ = idle => break,
                    down = conn.recv() => Event::Down(down),
                    up = udp.read(up_buf) => Event::Up(up),
                }
            };
            match event {
                Event::Up(Ok(0) | Err(_)) | Event::Down(Err(_)) => break,
                Event::Up(Ok(n)) => {
                    let pkt = UdpPacket {
                        src: dst_addr,
                        dst: dst_addr,
                        data: bytes::Bytes::copy_from_slice(&up_buf[..n]),
                    };
                    if conn.send(&pkt).await.is_err() {
                        break;
                    }
                    rc.up
                        .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                    ctx.stats.add_up(n as u64);
                    prefer_up = false;
                }
                Event::Down(Ok(pkt)) => {
                    use tokio::io::AsyncWriteExt;
                    if udp.write_all(&pkt.data).await.is_err() {
                        break;
                    }
                    rc.down
                        .fetch_add(pkt.data.len() as u64, std::sync::atomic::Ordering::Relaxed);
                    ctx.stats.add_down(pkt.data.len() as u64);
                    prefer_up = true;
                }
            }
            tokio::task::consume_budget().await;
        }
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = forward => {}
    }
    ctx.conns.remove(rc.id);
    Ok(())
}

mod dns_gate;
use dns_gate::{DNS_LIMIT, DnsGate, servfail};
pub use dns_gate::{DnsMetrics, clear_dns_fail_cache, dns_metrics, set_dns_concurrency};

async fn handle_dns(
    udp: ipstack::IpStackUdpStream,
    gate: Arc<DnsGate>,
    pool: Arc<FakeIpPool>,
    live_dns: LiveDns,
    fake_ip_enabled: bool,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut reader, mut writer) = tokio::io::split(udp);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<dns_gate::Reply>(64);
    let writer_task = tokio::spawn(async move {
        while let Some(reply) = rx.recv().await {
            if let Ok(Err(_)) =
                tokio::time::timeout_at(reply.deadline, writer.write_all(&reply.bytes)).await
            {
                break;
            }
        }
    });
    let mut buf = vec![0u8; 1500];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 || tx.is_closed() {
            break;
        }
        if n < 12 || vp_dns::wire::parse_query(&buf[..n]).is_none() {
            continue;
        }
        // Bound queued and executing work before copying packets or spawning.
        let Some(ticket) = gate.admit() else { continue };
        let query = buf[..n].to_vec();
        let pool = pool.clone();
        let (gate, tx) = (gate.clone(), tx.clone());
        // 每条查询读一次实时快照：热重载后的上游/hosts/过滤名单/ipv6/Fake-IP 开关立刻生效。
        let (resolver, filter, ipv6, live_fake_ip, pool) = match &live_dns {
            LiveDns::Handle(handle) => {
                let snap = handle.snapshot();
                (
                    snap.resolver,
                    snap.fake_ip_filter,
                    snap.ipv6,
                    snap.fake_ip.is_some(),
                    snap.fake_ip.unwrap_or_else(|| pool.clone()),
                )
            }
            LiveDns::Fixed { .. } => {
                let (resolver, filter, ipv6, enabled) = live_dns.snapshot(fake_ip_enabled);
                (resolver, filter, ipv6, enabled, pool.clone())
            }
        };
        tokio::spawn(async move {
            let bytes = gate
                .answer_with_cache(
                    &query,
                    ticket.deadline,
                    resolver.cache_enabled(),
                    build_dns_reply(&query, &pool, &resolver, &filter, ipv6, live_fake_ip),
                )
                .await;
            let _ = tx.try_send(dns_gate::Reply {
                deadline: ticket.deadline,
                bytes,
                _ticket: ticket,
            });
        });
    }
    drop(tx);
    let _ = writer_task.await;
}

/// `fake_ip_enabled` 是全局 Fake-IP 开关：关闭时一律走真实解析，
/// 与独立 DNS 服务（`dns.enhanced-mode` 非 fake-ip）保持同一语义。
pub async fn build_dns_reply(
    query: &[u8],
    pool: &Arc<FakeIpPool>,
    resolver: &Arc<Resolver>,
    filter: &[String],
    ipv6: bool,
    fake_ip_enabled: bool,
) -> Vec<u8> {
    let Some((_id, name, qtype)) = vp_dns::wire::parse_query(query) else {
        return vp_dns::wire::build_empty_response(query);
    };
    const A: u16 = 1;
    const PTR: u16 = 12;
    const AAAA: u16 = 28;
    const SVCB: u16 = 64;
    const HTTPS: u16 = 65;

    if matches!(qtype, A | AAAA) {
        if let Some(ips) = resolver.lookup_hosts(&name, true) {
            return address_reply(query, &ips, qtype == AAAA);
        }
    }
    let fake_mode = fake_ip_enabled && !vp_dns::is_fake_ip_filtered(&name, filter);

    if qtype == PTR {
        if fake_ip_enabled {
            if let Some(ip) = parse_ptr_name(&name) {
                if let Some(domain) = pool.reverse(IpAddr::V4(ip)) {
                    return vp_dns::wire::build_ptr_response(query, &domain);
                }
            }
        }
    } else if qtype == A && fake_mode {
        if let Some(ip) = pool.allocate(&name) {
            return vp_dns::wire::build_a_response(query, ip);
        }
    } else if qtype == AAAA && fake_mode && !ipv6 {
        return vp_dns::wire::build_empty_response(query);
    } else if (qtype == HTTPS || qtype == SVCB) && fake_mode {
        // 关键性能优化：对 fake-ip 域名直接应答空记录（NOERROR 且 0 应答），
        // 彻底根除现代浏览器并发查询 Type 65 导致的 1~3 秒白屏/转圈卡顿，
        // 同时避免通过 IPv4Hint / IPv6Hint 拿到真 IP 绕过虚拟网卡分流
        return vp_dns::wire::build_empty_response(query);
    }

    if matches!(qtype, A | AAAA) {
        return match resolver.resolve_tun(&name, qtype == AAAA).await {
            Ok(ips) => address_reply(query, &ips, qtype == AAAA),
            Err(Error::DnsCode(code)) => {
                let mut reply = vp_dns::wire::build_empty_response(query);
                reply[3] |= code & 15;
                reply
            }
            Err(_) => servfail(query),
        };
    }

    // Preserve the raw wire response for non-address record types when a UDP upstream exists.
    // DoH-only configs have no UDP upstream: reply with NOERROR empty rather than SERVFAIL
    // so browsers and stub resolvers do not stall or fall back on Type 65 HTTPS queries.
    let Some(up) = resolver.first_udp_server() else {
        return vp_dns::wire::build_empty_response(query);
    };
    if let Ok(fwd) = vp_transport::create_udp_socket("0.0.0.0:0".parse().unwrap()) {
        if fwd.connect(up).await.is_ok() && fwd.send(query).await.is_ok() {
            let mut buf = vec![0u8; 1500];
            if let Ok(Ok(n)) =
                tokio::time::timeout(std::time::Duration::from_millis(1500), fwd.recv(&mut buf))
                    .await
            {
                let out = buf[..n].to_vec();
                if n < 12
                    || out[2] & 0x80 == 0
                    || vp_dns::wire::parse_query(&out) != vp_dns::wire::parse_query(query)
                {
                    return servfail(query);
                }
                return out;
            }
        }
    }
    servfail(query)
}

fn address_reply(query: &[u8], ips: &[IpAddr], v6: bool) -> Vec<u8> {
    let mut response = vp_dns::wire::build_empty_response(query);
    let header = response.len();
    let mut count = 0u16;
    for ip in ips {
        let answer = match ip {
            IpAddr::V4(ip) if !v6 => vp_dns::wire::build_a_response(query, *ip),
            IpAddr::V6(ip) if v6 => vp_dns::wire::build_aaaa_response(query, *ip),
            _ => continue,
        };
        if response.len() + answer.len() - header > 512 {
            break;
        }
        response.extend_from_slice(&answer[header..]);
        count += 1;
    }
    response[6..8].copy_from_slice(&count.to_be_bytes());
    response
}

fn parse_ptr_name(name: &str) -> Option<std::net::Ipv4Addr> {
    let prefix = name.strip_suffix(".in-addr.arpa")?;
    let parts: Vec<&str> = prefix.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    Some(std::net::Ipv4Addr::new(
        parts[3].parse().ok()?,
        parts[2].parse().ok()?,
        parts[1].parse().ok()?,
        parts[0].parse().ok()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vp_dns::wire;

    // build_dns_reply 的纯逻辑验证（不涉真实 TUN 设备）：
    // fake-ip 分配 / AAAA 空 / PTR 反查 / 上游转发
    #[tokio::test]
    async fn dns_hijack_fake_ip_flow() {
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/16").unwrap());
        let resolver = Arc::new(Resolver::system());
        let filter: Vec<String> = Vec::new();
        let q = wire::build_query(0xabcd, "www.google.com", wire::QType::A);
        let reply = build_dns_reply(&q, &pool, &resolver, &filter, false, true).await;
        let msg = wire::parse_response(&reply).unwrap();
        assert_eq!(msg.id, 0xabcd);
        let ips = wire::extract_ips(&msg, wire::TYPE_A);
        assert_eq!(ips.len(), 1);
        assert!(pool.contains(ips[0].0), "应返回 fake-ip");
        // 稳定性
        let reply2 = build_dns_reply(&q, &pool, &resolver, &filter, false, true).await;
        let ip2 = wire::extract_ips(&wire::parse_response(&reply2).unwrap(), wire::TYPE_A)[0].0;
        assert_eq!(ips[0].0, ip2);

        // AAAA → 空应答
        let q6 = wire::build_query(0x0002, "www.google.com", wire::QType::Aaaa);
        let r6 = build_dns_reply(&q6, &pool, &resolver, &filter, false, true).await;
        assert!(wire::extract_ips(&wire::parse_response(&r6).unwrap(), wire::TYPE_AAAA).is_empty());

        // HTTPS (Type 65) → 极速空应答（根除浏览器 3 秒卡顿）
        let q_https = wire::build_query(0x0065, "www.google.com", wire::QType::Https);
        let r_https = build_dns_reply(&q_https, &pool, &resolver, &filter, false, true).await;
        let msg_https = wire::parse_response(&r_https).unwrap();
        assert_eq!(msg_https.id, 0x0065);
        assert!(
            msg_https.answers.is_empty(),
            "Fake-IP 域名 Type 65 应立即返回空应答"
        );
    }

    /// 回归（#02）：Fake-IP 关闭后，TUN DNS 劫持不得再返回虚拟 IP。
    /// 之前只要 TUN 在跑（Android 恒为启用），池还在就继续应答 198.18.x.x。
    #[tokio::test]
    async fn dns_hijack_respects_fake_ip_switch() {
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/16").unwrap());
        // 无 UDP 上游、无系统解析 → 关闭 fake-ip 时只能返回空应答，
        // 但绝不能是池里的虚拟 IP
        let resolver = Arc::new(Resolver::new(vec![]));
        let filter: Vec<String> = Vec::new();
        let q = wire::build_query(0x1111, "switch.example", wire::QType::A);

        let fake = build_dns_reply(&q, &pool, &resolver, &filter, false, true).await;
        let fake_ips = wire::extract_ips(&wire::parse_response(&fake).unwrap(), wire::TYPE_A);
        assert_eq!(fake_ips.len(), 1, "开启时返回虚拟 IP");
        assert!(pool.contains(fake_ips[0].0));

        let real = build_dns_reply(&q, &pool, &resolver, &filter, false, false).await;
        let real_ips = wire::extract_ips(&wire::parse_response(&real).unwrap(), wire::TYPE_A);
        assert!(
            real_ips.is_empty(),
            "关闭 Fake-IP 后不得返回虚拟 IP: {real_ips:?}"
        );

        // PTR 同样尊重开关
        let ip = pool.allocate("switch.example").unwrap();
        let o = ip.octets();
        let ptr = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
        let mut qptr = wire::build_query(0x22, &ptr, wire::QType::A);
        let len = qptr.len();
        qptr[len - 4] = 0;
        qptr[len - 3] = 12;
        let on = build_dns_reply(&qptr, &pool, &resolver, &filter, false, true).await;
        assert_eq!(
            wire::parse_response(&on).unwrap().answers.len(),
            1,
            "开启时 PTR 可反查"
        );
        let off = build_dns_reply(&qptr, &pool, &resolver, &filter, false, false).await;
        assert!(
            wire::parse_response(&off).unwrap().answers.is_empty(),
            "关闭后 PTR 不得反查出域名"
        );
    }

    #[tokio::test]
    async fn dns_hijack_ptr() {
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/16").unwrap());
        let ip = pool.allocate("ptr.test").unwrap();
        let resolver = Arc::new(Resolver::system());
        let filter: Vec<String> = Vec::new();
        let o = ip.octets();
        let name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
        let q = wire::build_query(0x33, &name, wire::QType::A);
        // PTR 查询要 qtype=12；手工改写 qtype 字节
        let mut q = q;
        let len = q.len();
        q[len - 4] = 0;
        q[len - 3] = 12;
        let reply = build_dns_reply(&q, &pool, &resolver, &filter, false, true).await;
        // rdata 末段: [len hi][len lo][labels...]
        let msg = wire::parse_response(&reply).unwrap();
        assert_eq!(msg.answers.len(), 1);
        // rdata 尾部标签序列: [3]ptr[4]test[0]
        let expect: Vec<u8> =
            [vec![3], b"ptr".to_vec(), vec![4], b"test".to_vec(), vec![0]].concat();
        let tail = &reply[reply.len() - expect.len()..];
        assert_eq!(tail, &expect[..], "PTR rdata 应含域名标签");
    }

    /// 实时 DNS 句柄：热重载 swap 之后，TUN 数据面的 DNS 应答立刻跟着换，
    /// 不用重建 TUN。之前数据面把启动时的 resolver/filter/ipv6 克隆一份存死，
    /// DNS 设置热重载后 TUN 仍按旧配置应答。
    #[tokio::test]
    async fn tun_dns_uses_live_handle_after_reload() {
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/16").unwrap());
        let handle = Arc::new(vp_dns::DnsRuntimeHandle::new(
            Arc::new(Resolver::new(vec![])),
            Some(pool.clone()),
            Vec::new(),
            false,
        ));
        let live = LiveDns::Handle(handle.clone());

        // 初始：Fake-IP 开、ipv6 关
        let (_, _, ipv6, fake_ip) = live.snapshot(true);
        assert!(!ipv6);
        assert!(fake_ip, "句柄里有池 → Fake-IP 视为开启");

        // 热重载把 Fake-IP 关掉（swap 成 None）+ ipv6 打开
        handle.swap(
            Arc::new(Resolver::new(vec![])),
            None,
            vec!["+.lan".into()],
            true,
        );
        let (_, filter, ipv6, fake_ip) = live.snapshot(true);
        assert!(ipv6, "ipv6 随快照更新");
        assert!(!fake_ip, "池被清掉后数据面不得再按 Fake-IP 应答");
        assert_eq!(filter.as_slice(), ["+.lan"], "过滤名单随快照更新");

        // 没有句柄时仍用启动快照
        let fixed = LiveDns::Fixed {
            resolver: Arc::new(Resolver::new(vec![])),
            filter: Arc::new(Vec::new()),
            ipv6: false,
        };
        let (_, _, ipv6, fake_ip) = fixed.snapshot(true);
        assert!(!ipv6);
        assert!(fake_ip);
    }

    /// #08：数据面健康状态要如实反映异常退出，供宿主上报与恢复。
    #[test]
    fn tun_health_tracks_failures() {
        let h = new_tun_health();
        {
            let g = h.lock().unwrap();
            assert!(g.running);
            assert_eq!(g.failures, 0);
            assert!(g.error.is_none());
        }
        // 状态对象是共享的：拿到句柄的一侧能看到更新
        let another = h.clone();
        h.lock().unwrap().mark_failed("device gone".into());
        let g = another.lock().unwrap();
        assert!(!g.running);
        assert_eq!(g.failures, 1);
        assert_eq!(g.error.as_deref(), Some("device gone"));
        drop(g);

        h.lock().unwrap().mark_running();
        let g = h.lock().unwrap();
        assert!(g.running, "重建成功后应恢复 running");
        assert!(g.error.is_none(), "恢复后清掉上次错误");
        assert_eq!(g.failures, 1, "累计失败次数保留");
        drop(g);

        h.lock().unwrap().mark_stopped();
        assert!(!h.lock().unwrap().running);
    }
}

#[tokio::test]
async fn tun_eof_notifies_supervisor() {
    let (dev, peer) = tokio::io::duplex(32);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut stack = IpStack::new(
        IpStackConfig::default(),
        WatchedTun {
            dev,
            failed: Some(tx),
        },
    );
    drop(peer);
    tokio::select! {
        reason = rx => assert_eq!(reason.unwrap(), "TUN EOF"),
        _ = stack.accept() => panic!("unexpected stream"),
        _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => panic!("silent EOF"),
    }
}
