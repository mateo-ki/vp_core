//! vp-transport：传输层（TCP / TLS / WebSocket / HTTP 伪装）。

use std::sync::Arc;

pub mod grpc;
pub mod hpke;
pub mod http;
pub mod httpupgrade;
pub mod quic;
pub mod reality_server;
pub mod tls;
pub mod utls;
pub mod ws;
pub mod xhttp;

pub type ProxyStreamBox = Box<dyn vp_core::ProxyStream>;

pub use http::{HttpConfig, HttpStream, http_handshake_client};
pub use reality_server::{RealityHandshakeResult, RealityServerConfig, reality_server_handshake};
pub use tls::{TlsClientConfig, connect_tls, tls_acceptor, tls_connect};
pub use ws::{WsConfig, WsStream, ws_handshake_client, ws_handshake_server};

use std::time::Duration;
use vp_common::Result;
use vp_core::ProxyStream;

/// 套接字调优快照（报告任务7 第一阶段）：四个独立 Atomic 合并为单一
/// `RwLock<SocketTuning>`，tune() 一次读取拿到**一致**的配置快照，
/// 不再出现"半新半旧"的混合参数。真正的多 Runtime 实例化（每 AppRuntime
/// 一份 SocketTuning）等出现第二个 Runtime 时再做——单实例进程里
/// 全局快照与实例语义等价。
#[derive(Debug, Clone, Copy)]
pub struct SocketTuning {
    pub rcvbuf: usize,
    pub sndbuf: usize,
    pub tcp_nodelay: bool,
    pub keepalive_secs: u64,
    pub tcp_bbr: bool,
    pub tcp_fast_open: bool,
    pub reuse_port: bool,
}

static TUNING: std::sync::RwLock<SocketTuning> = std::sync::RwLock::new(SocketTuning {
    rcvbuf: 0,
    sndbuf: 0,
    tcp_nodelay: true,
    keepalive_secs: 60,
    tcp_bbr: false,
    tcp_fast_open: false,
    reuse_port: false,
});

/// 当前生效的调优快照（一致读取）
pub fn tuning_snapshot() -> SocketTuning {
    *TUNING.read().unwrap()
}

/// 全局配置套接字发送与接收缓冲区及 TCP 调优参数
pub fn set_global_tuning(
    rcvbuf: usize,
    sndbuf: usize,
    tcp_nodelay: bool,
    tcp_keepalive_secs: u64,
    tcp_bbr: bool,
    tcp_fast_open: bool,
    reuse_port: bool,
) {
    *TUNING.write().unwrap() = SocketTuning {
        rcvbuf,
        sndbuf,
        tcp_nodelay,
        keepalive_secs: if tcp_keepalive_secs == 0 {
            60
        } else {
            tcp_keepalive_secs
        },
        tcp_bbr,
        tcp_fast_open,
        reuse_port,
    };
}

/// 绑定带有高性能套接字选项的 TCP 监听器：
/// - SO_REUSEPORT (Linux/Unix): 多线程内核级负载均衡
/// - TCP_FASTOPEN (Linux): 降低握手延迟
/// - SO_REUSEADDR (所有平台): 快速重启防端口占用
pub fn bind_tcp_listener_with_opts(
    addr: std::net::SocketAddr,
    _reuse_port: bool,
    _tcp_fast_open: bool,
) -> std::io::Result<tokio::net::TcpListener> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;

    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
    if _reuse_port {
        let _ = socket.set_reuse_port(true);
    }

    #[cfg(target_os = "linux")]
    if _tcp_fast_open {
        use std::os::unix::io::AsRawFd;
        let qlen: libc::c_int = 256;
        unsafe {
            let _ = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                &qlen as *const _ as *const libc::c_void,
                std::mem::size_of_val(&qlen) as libc::socklen_t,
            );
        }
    }

    // TCP_DEFER_ACCEPT：内核等到客户端首个带真实数据的包才唤醒 accept()，
    // 消除"三次握手完成但首包未达"的空唤醒上下文切换；只握手不发包的端口扫描器零唤醒。
    // 全部 TCP 入站协议（mixed/socks5/http/redir/tproxy/各服务端）均为客户端先发言，语义安全。
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let secs: libc::c_int = 3;
        unsafe {
            let _ = libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_DEFER_ACCEPT,
                &secs as *const _ as *const libc::c_void,
                std::mem::size_of_val(&secs) as libc::socklen_t,
            );
        }
    }

    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    tokio::net::TcpListener::from_std(socket.into())
}

/// 多监听器绑定（SO_REUSEPORT）：多核 Linux 下每个 accept 循环持独立 listener，
/// 内核按四元组哈希把新连接硬分流到不同接收队列，打散单套接字 accept 互斥与 epoll 惊群。
/// 非 Linux 平台退化为单监听器（reuse_port 标志自动忽略）。
pub fn bind_tcp_listener_many(
    addr: std::net::SocketAddr,
    count: usize,
) -> std::io::Result<Vec<tokio::net::TcpListener>> {
    let t = tuning_snapshot();
    let n = count.max(1);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        // 多监听器的存在前提就是 SO_REUSEPORT：必须强制开启，不能跟随全局
        // tuning 默认值（false）——否则第 2+ 个 listener bind 时 EADDRINUSE，
        // 多核 Linux 上整个入站起不来（count==1 时该标志无副作用）
        out.push(bind_tcp_listener_with_opts(addr, true, t.tcp_fast_open)?);
    }
    Ok(out)
}

/// 入站多监听器数量：Linux 且 >= 4 核时启用 REUSEPORT 分流（上限 8，避免小机过度开槽）
#[cfg(target_os = "linux")]
pub fn inbound_listener_count() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if cpus >= 4 { cpus.min(8) } else { 1 }
}

#[cfg(not(target_os = "linux"))]
pub fn inbound_listener_count() -> usize {
    1
}

/// 使用当前全局调优配置绑定 TCP 监听器
pub fn bind_tcp_listener(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let t = tuning_snapshot();
    bind_tcp_listener_with_opts(addr, t.reuse_port, t.tcp_fast_open)
}

/// 套接字调优：内核持有的所有 TCP 连接统一设置。
/// - TCP_NODELAY：关闭 Nagle，交互流量不被合并延迟（流畅的关键）
/// - SO_RCVBUF / SO_SNDBUF：高带宽时延积 (BDP) 窗口放大
/// - TCP keepalive：探测对端僵死连接，避免句柄泄漏（稳定的保障）
/// - TCP BBR：Linux 平台下的拥塞控制优化
pub fn tune(stream: &tokio::net::TcpStream) {
    let sock = socket2::SockRef::from(stream);
    let t = tuning_snapshot();
    let _ = sock.set_tcp_nodelay(t.tcp_nodelay);

    // TCP_QUICKACK：首包阶段关闭延迟 ACK（Linux 默认最长可拖 40ms），
    // TLS ClientHello 与协议首帧往返不再等待捎带确认（尽力而为，随内核交互自动失效）
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of_val(&one) as libc::socklen_t,
            );
        }
    }

    if t.rcvbuf > 0 {
        let _ = sock.set_recv_buffer_size(t.rcvbuf);
    }
    if t.sndbuf > 0 {
        let _ = sock.set_send_buffer_size(t.sndbuf);
    }

    let is_loopback = stream
        .peer_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
    if !is_loopback && t.keepalive_secs > 0 {
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(t.keepalive_secs))
            .with_interval(Duration::from_secs(15));
        #[cfg(not(any(target_os = "macos", target_os = "ios")))]
        let ka = ka.with_retries(3);
        let _ = sock.set_tcp_keepalive(&ka);
    }

    #[cfg(target_os = "linux")]
    if t.tcp_bbr {
        use std::os::fd::AsRawFd;
        unsafe {
            let cc = b"bbr\0";
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                cc.as_ptr() as *const libc::c_void,
                cc.len() as libc::socklen_t,
            );
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        unsafe {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of_val(&one) as libc::socklen_t,
            );
        }
    }
}

/// 针对 Linux 内核重置 quickack 的特性，在关键交互前强制快速确认（消除 40ms Delayed ACK 停顿）
pub fn tune_quickack(stream: &tokio::net::TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        unsafe {
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_QUICKACK,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of_val(&one) as libc::socklen_t,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = stream;
}

/// REALITY 扩展配置（VLESS / Trojan 专有，对标 Xray-core / sing-box）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RealityConfig {
    /// 32 字节服务端静态 Curve25519 公钥
    pub public_key: [u8; 32],
    /// 0~8 字节 short_id（不足 8 字节右补零）
    pub short_id: [u8; 8],
    /// 爬虫探测路径（如 "/"）
    pub spider_x: Option<String>,
    /// 是否在 ClientHello 中携带后量子混合密钥交换 X25519MLKEM768（0x11ec）
    pub support_x25519mlkem768: bool,
}

impl RealityConfig {
    /// 启用或关闭后量子混合密钥交换 `X25519MLKEM768`（`0x11ec`）。
    pub fn with_x25519mlkem768(mut self, enabled: bool) -> Self {
        self.support_x25519mlkem768 = enabled;
        self
    }
}

pub fn parse_reality_config(
    public_key_str: &str,
    short_id_str: Option<&str>,
    spider_x: Option<String>,
) -> Result<RealityConfig> {
    let clean_pk = public_key_str.trim();
    let pk_bytes = if clean_pk.len() == 64 && clean_pk.chars().all(|c| c.is_ascii_hexdigit()) {
        hex_decode(clean_pk).map_err(|e| {
            vp_common::Error::Config(format!("REALITY public_key 十六进制解码失败: {e}"))
        })?
    } else {
        use base64::Engine;
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        URL_SAFE_NO_PAD
            .decode(clean_pk)
            .or_else(|_| URL_SAFE.decode(clean_pk))
            .or_else(|_| STANDARD_NO_PAD.decode(clean_pk))
            .or_else(|_| STANDARD.decode(clean_pk))
            .map_err(|e| {
                vp_common::Error::Config(format!("REALITY public_key base64解码失败: {e}"))
            })?
    };
    if pk_bytes.len() != 32 {
        return Err(vp_common::Error::Config(format!(
            "REALITY public_key 必须为 32 字节 (当前 {} 字节)",
            pk_bytes.len()
        )));
    }
    let mut public_key = [0u8; 32];
    public_key.copy_from_slice(&pk_bytes);

    let mut short_id = [0u8; 8];
    if let Some(sid) = short_id_str {
        let clean_sid = sid.trim();
        if !clean_sid.is_empty() {
            let decoded = hex_decode(clean_sid).map_err(|e| {
                vp_common::Error::Config(format!("REALITY short_id 十六进制解码失败: {e}"))
            })?;
            if decoded.len() > 8 {
                return Err(vp_common::Error::Config(format!(
                    "REALITY short_id 最长 8 字节 (16 字符)，当前 {} 字节",
                    decoded.len()
                )));
            }
            short_id[..decoded.len()].copy_from_slice(&decoded);
        }
    }

    Ok(RealityConfig {
        public_key,
        short_id,
        spider_x,
        support_x25519mlkem768: false,
    })
}

fn hex_decode(s: &str) -> std::result::Result<Vec<u8>, &'static str> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err("长度必须为偶数");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).ok_or("非法字符")? as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).ok_or("非法字符")? as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// 节点声明的 ECH（Encrypted Client Hello）请求（Clash `ech-opts` / 分享链接 `ech=` 参数）
#[derive(Debug, Clone)]
pub struct EchRequest {
    /// 节点配置直接携带的 ECHConfigList（base64 解码后）；优先于 DNS 查询
    pub config: Option<Vec<u8>>,
    /// DNS HTTPS(type65) 记录查询名；缺省用 SNI/服务器域名
    pub query_name: Option<String>,
    /// 查询 ECH 记录专用的 DoH URL（分享链接 `ech=name+doh` 携带）；优先于全局解析器
    pub doh: Option<String>,
}

/// shadow-tls 外层包装参数（握手由 vp-protocol::dial_transport / wrap_transport_over
/// 统一处理：先 shadow-tls 客户端握手，再叠加内层 TLS/WS/gRPC 传输层；仅承载数据）
#[derive(Debug, Clone)]
pub struct ShadowTlsClientCfg {
    pub password: String,
    /// 伪装站域名（写入 ClientHello SNI，需与对端 camouflage 配置一致）
    pub sni: String,
    /// 内核仅实现 v3（strict 模式）
    pub version: u32,
}

/// 传输配置（各协议出站共用）
#[derive(Debug, Clone, Default)]
pub struct TransportConfig {
    pub tls: bool,
    pub server_name: Option<String>,
    pub skip_cert_verify: bool,
    /// client-fingerprint 原值：仅 REALITY 握手使用（内置单一 ClientHello 模板）；
    /// 其余 TLS 走 rustls，设置了也不生效（运行时提示一次）
    pub fingerprint: Option<String>,
    /// 节点显式声明的 ALPN；为空时按传输类型推导（grpc→h2，ws→http/1.1）
    pub alpn: Vec<String>,
    /// network: "ws" 时启用 WebSocket
    pub ws: Option<WsConfig>,
    /// network: "http" 时启用 HTTP 伪装传输
    pub http: Option<http::HttpConfig>,
    /// network: "httpupgrade" 时启用 HTTPUpgrade（101 后裸流，无 ws 帧）
    pub httpupgrade: Option<httpupgrade::HttpUpgradeConfig>,
    /// network: "grpc" 时启用 gRPC（要求 TLS + ALPN h2）
    pub grpc: Option<grpc::GrpcConfig>,
    /// network: "xhttp" 时启用 XHTTP（SplitHTTP 后继；TLS + ALPN h2）
    pub xhttp: Option<xhttp::XhttpConfig>,
    /// REALITY 认证扩展
    pub reality: Option<RealityConfig>,
    /// ECH（Encrypted Client Hello）
    pub ech: Option<EchRequest>,
    /// shadow-tls 外层（vless/vmess/trojan 等流型协议可叠加）
    pub shadow_tls: Option<ShadowTlsClientCfg>,
    /// 节点专属出站网络选项（独立网卡绑定 interface-name / 路由标记 routing-mark）
    pub socket_opts: Option<SocketOpts>,
}

impl TransportConfig {
    /// 去掉 shadow-tls 外层的副本（vp-protocol 完成 shadow-tls 握手后，
    /// 剩余传输层按普通流程叠加，避免重复处理）
    pub fn clone_without_shadow_tls(&self) -> TransportConfig {
        let mut c = self.clone();
        c.shadow_tls = None;
        c
    }
}

/// ALPN 取值：节点显式声明的优先，否则按传输类型推导
/// （grpc/xhttp→h2，ws/httpupgrade→http/1.1）
fn explicit_or_derived_alpn(cfg: &TransportConfig, grpc: &[String], ws: &[String]) -> Vec<String> {
    if !cfg.alpn.is_empty() {
        return cfg.alpn.clone();
    }
    if cfg.grpc.is_some() || cfg.xhttp.is_some() {
        return grpc.to_vec();
    }
    if cfg.ws.is_some() || cfg.httpupgrade.is_some() {
        return ws.to_vec();
    }
    Vec::new()
}

const UTLS_FALLBACK_TTL: Duration = Duration::from_secs(15 * 60);
const UTLS_FALLBACK_CAP: usize = 1024;
type UtlsFallbackKey = (String, Option<String>, Vec<String>);

fn utls_fallback_hosts()
-> &'static std::sync::Mutex<std::collections::HashMap<UtlsFallbackKey, std::time::Instant>> {
    static S: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<UtlsFallbackKey, std::time::Instant>>,
    > = std::sync::OnceLock::new();
    S.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn utls_cache_key(server_host: &str, cfg: &TransportConfig, alpn: &[String]) -> UtlsFallbackKey {
    (
        server_host.to_ascii_lowercase(),
        cfg.server_name.as_deref().map(str::to_ascii_lowercase),
        alpn.to_vec(),
    )
}

pub fn note_utls_fallback_for_cfg(server_host: &str, cfg: &TransportConfig) {
    let alpn = explicit_or_derived_alpn(cfg, &["h2".into()], &["http/1.1".into()]);
    let key = utls_cache_key(server_host, cfg, &alpn);
    let mut map = utls_fallback_hosts().lock().unwrap();
    let now = std::time::Instant::now();
    if map.len() >= UTLS_FALLBACK_CAP {
        map.retain(|_, ts| now.duration_since(*ts) < UTLS_FALLBACK_TTL);
        if map.len() >= UTLS_FALLBACK_CAP {
            map.clear();
        }
    }
    map.insert(key, now);
}

fn utls_fallback_rejected(server_host: &str, cfg: &TransportConfig, alpn: &[String]) -> bool {
    let key = utls_cache_key(server_host, cfg, alpn);
    let mut map = utls_fallback_hosts().lock().unwrap();
    match map.get(&key).copied() {
        Some(ts) if ts.elapsed() < UTLS_FALLBACK_TTL => true,
        Some(_) => {
            map.remove(&key);
            false
        }
        None => false,
    }
}

/// 仅对 TLS 版本/扩展/套件兼容性错误回退标准 rustls；网络瞬断与证书/安全校验失败绝不静默降级
fn is_utls_compat_error(err: &vp_common::Error) -> bool {
    match err {
        vp_common::Error::Unsupported(_) => true,
        vp_common::Error::Io(_) => false,
        vp_common::Error::Proto(msg) => {
            !msg.contains("证书")
                && !msg.contains("签名")
                && !msg.contains("对端关闭")
                && !msg.contains("低阶无效点")
        }
        vp_common::Error::ProtoMsg(msg) => {
            !msg.contains("证书")
                && !msg.contains("签名")
                && !msg.contains("verifier")
                && !msg.contains("解密失败")
        }
        _ => false,
    }
}

/// 在任意底层流之上层叠传输层封装（gRPC / TLS / uTLS / REALITY / WebSocket）
pub async fn wrap_transport(
    stream: Box<dyn ProxyStream>,
    server_host: &str,
    cfg: &TransportConfig,
) -> Result<Box<dyn ProxyStream>> {
    if let Some(g) = &cfg.grpc {
        if let Some(fp) = &cfg.fingerprint {
            static WARNED_GRPC: std::sync::Once = std::sync::Once::new();
            WARNED_GRPC.call_once(|| {
                tracing::warn!(
                    "gRPC 传输节点上的 client-fingerprint {fp:?} 暂走 rustls h2（本提示每进程一次）"
                )
            });
        }
        // grpc 生态默认 TLS + ALPN h2
        let tls = tls::tls_connect(
            stream,
            server_host,
            &tls::TlsClientConfig {
                skip_cert_verify: cfg.skip_cert_verify,
                server_name: cfg.server_name.clone(),
                alpn: vec!["h2".into()],
                ech_config: None,
            },
        )
        .await?;
        let s = grpc::grpc_connect(tls, server_host, g).await?;
        return Ok(Box::new(s));
    }
    if cfg.tls || cfg.reality.is_some() {
        // ECH 配置解析（ech-opts.config 优先，其次 DoH / DNS HTTPS 记录；解析器带缓存）
        let ech_config: Option<Arc<Vec<u8>>> = match &cfg.ech {
            Some(req) => match &req.config {
                Some(bytes) => Some(Arc::new(bytes.clone())),
                None => {
                    let qname = req
                        .query_name
                        .clone()
                        .or_else(|| cfg.server_name.clone())
                        .unwrap_or_else(|| server_host.to_string());
                    // 分享链接携带的 DoH（如 https://dns.alidns.com/dns-query）最可信：
                    // 系统/内置解析器在污染网络下常拿不到 HTTPS(type65) 记录
                    if let Some(doh) = &req.doh {
                        let r = vp_dns::Resolver::new(vec![doh.clone()]);
                        r.query_https_ech(&qname).await
                    } else {
                        match tls::global_resolver() {
                            Some(res) => res.query_https_ech(&qname).await,
                            None => {
                                tracing::debug!(
                                    "ech-opts 已启用但全局 DNS 未就绪，跳过 ECH: {server_host}"
                                );
                                None
                            }
                        }
                    }
                }
            },
            None => None,
        };
        let plain_tls_alpn = explicit_or_derived_alpn(cfg, &["h2".into()], &["http/1.1".into()]);
        let use_utls_plain_tls = cfg.reality.is_none()
            && cfg.fingerprint.is_some()
            && ech_config.is_none()
            && cfg.xhttp.is_none()
            && !utls_fallback_rejected(server_host, cfg, &plain_tls_alpn);
        let tls: Box<dyn ProxyStream> = if cfg.reality.is_some() {
            let fp = cfg.fingerprint.as_deref().unwrap_or("chrome");
            if !utls::is_chrome_fingerprint(fp)? {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    tracing::warn!(
                        "client-fingerprint {fp:?} 尚未实现：REALITY 只有一套内置 ClientHello 模板，仍按该模板发送（本提示每进程一次）"
                    )
                });
            }
            let alpn = explicit_or_derived_alpn(cfg, &["h2".into()], &["http/1.1".into()]);
            let s = utls::utls_connect(
                stream,
                server_host,
                &utls::UtlsConfig {
                    server_name: cfg.server_name.clone(),
                    alpn,
                    skip_cert_verify: cfg.skip_cert_verify,
                    reality: cfg.reality.clone(),
                },
            )
            .await?;
            // 直接装箱（不经 Opaque）：XTLS Vision 需要经 ProxyStream::switch_to_raw_read 触达 UtlsStream
            Box::new(s)
        } else if use_utls_plain_tls {
            let fp = cfg.fingerprint.as_deref().unwrap_or("chrome");
            if !utls::is_chrome_fingerprint(fp)? {
                static WARNED_FP: std::sync::Once = std::sync::Once::new();
                WARNED_FP.call_once(|| {
                    tracing::warn!(
                        "client-fingerprint {fp:?} 尚未单独模板化，普通 TLS 使用内置 Chrome uTLS ClientHello（本提示每进程一次）"
                    )
                });
            }
            let alpn = explicit_or_derived_alpn(cfg, &["h2".into()], &["http/1.1".into()]);
            match utls::utls_connect(
                stream,
                server_host,
                &utls::UtlsConfig {
                    server_name: cfg.server_name.clone(),
                    alpn,
                    skip_cert_verify: cfg.skip_cert_verify,
                    reality: None,
                },
            )
            .await
            {
                Ok(s) => Box::new(s),
                Err(e) if is_utls_compat_error(&e) => {
                    return Err(vp_common::Error::Io(std::io::Error::other(format!(
                        "UTLS_RUSTLS_FALLBACK: {e}"
                    ))));
                }
                Err(e) => return Err(e),
            }
        } else {
            if cfg.xhttp.is_some() {
                if let Some(fp) = &cfg.fingerprint {
                    static WARNED_XHTTP: std::sync::Once = std::sync::Once::new();
                    WARNED_XHTTP.call_once(|| {
                        tracing::warn!(
                            "xhttp 节点上的 client-fingerprint {fp:?} 暂走 rustls 标准握手（本提示每进程一次）"
                        )
                    });
                }
            }
            let alpn = explicit_or_derived_alpn(cfg, &["h2".into()], &["http/1.1".into()]);
            let s = tls::tls_connect(
                stream,
                server_host,
                &tls::TlsClientConfig {
                    skip_cert_verify: cfg.skip_cert_verify,
                    server_name: cfg.server_name.clone(),
                    alpn,
                    ech_config,
                },
            )
            .await?;
            Box::new(vp_core::stream::Opaque(s))
        };
        if let Some(hu) = &cfg.httpupgrade {
            // HTTPUpgrade：101 后裸流（无 ws 帧封装）
            let s = httpupgrade::httpupgrade_connect(tls, server_host, hu).await?;
            return Ok(Box::new(vp_core::stream::Opaque(s)));
        }
        if let Some(ws) = &cfg.ws {
            let ws_stream = ws::ws_handshake_client(tls, server_host, ws).await?;
            return Ok(Box::new(ws_stream));
        }
        if let Some(h) = &cfg.http {
            let s = http::http_handshake_client(tls, server_host, h)?;
            return Ok(Box::new(s));
        }
        if let Some(x) = &cfg.xhttp {
            // XHTTP（SplitHTTP 后继）：h2 之上 GET 下行长流 + POST 上行
            let s = xhttp::xhttp_connect(tls, server_host, x).await?;
            return Ok(Box::new(s));
        }
        return Ok(tls);
    }
    if let Some(hu) = &cfg.httpupgrade {
        let s = httpupgrade::httpupgrade_connect(stream, server_host, hu).await?;
        return Ok(Box::new(vp_core::stream::Opaque(s)));
    }
    if let Some(ws) = &cfg.ws {
        let ws_stream = ws::ws_handshake_client(stream, server_host, ws).await?;
        return Ok(Box::new(ws_stream));
    }
    if let Some(h) = &cfg.http {
        let s = http::http_handshake_client(stream, server_host, h)?;
        return Ok(Box::new(s));
    }
    if let Some(x) = &cfg.xhttp {
        let s = xhttp::xhttp_connect(stream, server_host, x).await?;
        return Ok(Box::new(s));
    }
    Ok(stream)
}

/// 节点拨号专用的全局解析器（进程内唯一 DNS 配置，随配置加载注入）。
/// 只用于拨号"代理节点自身的服务器域名"，不影响业务目标的分流解析（那是 DIRECT/规则的事）。
static NODE_RESOLVER: std::sync::RwLock<Option<(std::sync::Arc<vp_dns::Resolver>, bool)>> =
    std::sync::RwLock::new(None);

/// 注入节点拨号解析器与 IPv6 偏好（vp-app 加载配置后调用；配置热重载会再次覆盖）。
pub fn set_global_node_resolver(resolver: std::sync::Arc<vp_dns::Resolver>, ipv6: bool) {
    if let Ok(mut slot) = NODE_RESOLVER.write() {
        *slot = Some((resolver, ipv6));
    }
}

pub fn global_node_resolver() -> Option<(std::sync::Arc<vp_dns::Resolver>, bool)> {
    NODE_RESOLVER.read().ok().and_then(|slot| slot.clone())
}

pub use vp_dns::{
    SocketProtectFn, connect_tcp_bound_with_opts, create_udp_socket_with_opts,
    get_bind_interface_index, get_bind_interface_name, get_routing_mark, has_socket_protect,
    set_bind_interface_index, set_bind_interface_name, set_routing_mark, set_socket_protect,
    set_socket_protect_handler,
};

/// 节点专属网络出站选项（优先于全局默认配置）
#[derive(Debug, Clone, Default)]
pub struct SocketOpts {
    pub interface_name: Option<String>,
    pub routing_mark: Option<u32>,
    pub ip_version: Option<vp_common::IpVersion>,
}

tokio::task_local! {
    pub static CURRENT_SOCKET_OPTS: Option<SocketOpts>;
}

/// 获取当前 task-local 作用域内注入的节点网络出站选项
pub fn current_socket_opts() -> Option<SocketOpts> {
    CURRENT_SOCKET_OPTS.try_with(|o| o.clone()).ok().flatten()
}

/// 创建 UDP 套接字，若配置了物理网卡索引/名称或 routing-mark 则绑定防止路由环路
pub fn create_udp_socket(
    bind_addr: std::net::SocketAddr,
) -> std::io::Result<tokio::net::UdpSocket> {
    let scoped = CURRENT_SOCKET_OPTS.try_with(|o| o.clone()).ok().flatten();
    let if_name = scoped.as_ref().and_then(|o| o.interface_name.as_deref());
    let mark = scoped.as_ref().and_then(|o| o.routing_mark);
    vp_dns::create_udp_socket_with_opts(bind_addr, if_name, mark)
}

/// 自动探测 Linux / macOS 的默认物理出站网卡名称（如 eth0 / en0，排除 vpcore-tun 与 lo）
pub fn detect_default_physical_interface_name() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            let mut best_if: Option<String> = None;
            let mut best_metric = u32::MAX;
            for line in content.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 8 {
                    let iface = cols[0];
                    let dest = cols[1];
                    let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
                    let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
                    let mask = cols[7];
                    if dest == "00000000"
                        && mask == "00000000"
                        && (flags & 0x1) != 0
                        && iface != "vpcore-tun"
                        && iface != "lo"
                        && metric < best_metric
                    {
                        best_metric = metric;
                        best_if = Some(iface.to_string());
                    }
                }
            }
            if let Some(ref name) = best_if {
                tracing::info!("Linux 自动探测到默认物理出站网卡: {name} (metric={best_metric})");
            }
            return best_if;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("interface:") {
                    let iface = rest.trim();
                    if !iface.is_empty() && iface != "vpcore-tun" && !iface.starts_with("utun") {
                        tracing::info!("macOS 自动探测到默认物理出站网卡: {iface}");
                        return Some(iface.to_string());
                    }
                }
            }
        }
    }
    None
}

/// 自动探测系统的物理出站网卡索引（用于 Windows TUN 模式防环路）
#[cfg(windows)]
pub fn detect_default_physical_interface() -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpForwardTable, MIB_IPFORWARDTABLE};

    let mut size: u32 = 0;
    unsafe {
        let ret = GetIpForwardTable(std::ptr::null_mut(), &mut size, 1);
        if ret != ERROR_INSUFFICIENT_BUFFER && ret != 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table_ptr = buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;
        if GetIpForwardTable(table_ptr, &mut size, 1) == 0 {
            let num_entries = (*table_ptr).dwNumEntries as usize;
            let rows_ptr = (*table_ptr).table.as_ptr();
            let mut best_if = 0;
            let mut best_metric = u32::MAX;

            for i in 0..num_entries {
                let row = *rows_ptr.add(i);
                // 默认路由：Destination 0.0.0.0 且 Mask 0.0.0.0
                if row.dwForwardDest == 0 && row.dwForwardMask == 0 && row.dwForwardNextHop != 0 {
                    // 排除 Fake-IP / TUN 保留网段 (198.18.0.0/15)
                    let hop_bytes = row.dwForwardNextHop.to_ne_bytes();
                    let is_tun_fake =
                        hop_bytes[0] == 198 && (hop_bytes[1] == 18 || hop_bytes[1] == 19);
                    if !is_tun_fake && row.dwForwardMetric1 < best_metric {
                        best_metric = row.dwForwardMetric1;
                        best_if = row.dwForwardIfIndex;
                    }
                }
            }
            if best_if > 0 {
                tracing::info!(
                    "自动从默认网关路由探测到物理出站网卡 IfIndex={best_if} (metric={best_metric})"
                );
                return Some(best_if);
            }
        }
    }
    tracing::warn!("未能自动探测物理出站网卡");
    None
}

#[cfg(not(windows))]
pub fn detect_default_physical_interface() -> Option<u32> {
    None
}

/// 建立 TCP 连接，若配置了物理网卡索引/名称或 routing-mark 则绑定防环路参数
pub async fn connect_tcp_stream(
    addr: std::net::SocketAddr,
) -> std::io::Result<tokio::net::TcpStream> {
    connect_tcp_stream_with_opts(addr, None).await
}

/// 建立带有节点专属网卡或路由标记覆盖的 TCP 连接
pub async fn connect_tcp_stream_with_opts(
    addr: std::net::SocketAddr,
    opts: Option<&SocketOpts>,
) -> std::io::Result<tokio::net::TcpStream> {
    let scoped = CURRENT_SOCKET_OPTS.try_with(|o| o.clone()).ok().flatten();
    let effective = opts.or(scoped.as_ref());
    let if_name = effective.and_then(|o| o.interface_name.as_deref());
    let mark = effective.and_then(|o| o.routing_mark);
    vp_dns::connect_tcp_bound_with_opts(addr, if_name, mark).await
}

// bind_socket_to_interface 已上移到 vp_dns（bind_tcp_socket_to_interface / connect_tcp_bound），
// DNS 上游与节点拨号共用同一套"UNICAST_IF + 源 IP 绑定"实现，避免两份实现漂移。

/// RFC 8305 双栈地址交叉编排：[v6_1, v4_1, v6_2, v4_2 ...]（v6 优先保序）。
/// IPv6 路由黑洞（国内家宽/部分移动网常见）下，错峰竞速 150ms 内即可落到 IPv4，
/// 无需依次等待多个 v6 地址逐个连接失败。
fn interleave_rfc8305(addrs: Vec<std::net::SocketAddr>) -> Vec<std::net::SocketAddr> {
    let (v6, v4): (Vec<_>, Vec<_>) = addrs
        .into_iter()
        .partition(|a: &std::net::SocketAddr| a.is_ipv6());
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (None, None) => break,
            (a, b) => {
                if let Some(x) = a {
                    out.push(x);
                }
                if let Some(x) = b {
                    out.push(x);
                }
            }
        }
    }
    out
}

/// 多地址竞速 TCP 拨号。
pub async fn dial_tcp_multi(
    host: &str,
    port: u16,
    budget: Duration,
) -> Result<tokio::net::TcpStream> {
    dial_tcp_multi_with_opts(host, port, budget, None).await
}

async fn dial_single_addr_hedged(
    addr: std::net::SocketAddr,
    host: &str,
    port: u16,
    budget: Duration,
    opts: Option<&SocketOpts>,
) -> Result<tokio::net::TcpStream> {
    const HEDGE_DELAY: Duration = Duration::from_millis(2500);
    let started = tokio::time::Instant::now();
    let deadline = started + budget;

    if budget <= HEDGE_DELAY + Duration::from_millis(500) {
        let tcp = tokio::time::timeout_at(deadline, connect_tcp_stream_with_opts(addr, opts))
            .await
            .map_err(|_| {
                vp_common::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("连接 {host}:{port} 超时"),
                ))
            })??;
        return Ok(tcp);
    }

    let first = connect_tcp_stream_with_opts(addr, opts);
    tokio::pin!(first);
    match tokio::time::timeout(HEDGE_DELAY, &mut first).await {
        Ok(res) => return res.map_err(vp_common::Error::Io),
        Err(_) => {
            tracing::debug!(
                "单地址拨号 {host}:{port} ({addr}) 首包逾 2.5s 未连上，并发发起冗余建链"
            );
        }
    }

    let second = connect_tcp_stream_with_opts(addr, opts);
    tokio::pin!(second);
    let raced = tokio::time::timeout_at(deadline, async {
        tokio::select! {
            r1 = &mut first => match r1 {
                Ok(tcp) => Ok(tcp),
                Err(_) => second.await,
            },
            r2 = &mut second => match r2 {
                Ok(tcp) => Ok(tcp),
                Err(_) => first.await,
            },
        }
    })
    .await
    .map_err(|_| {
        vp_common::Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("连接 {host}:{port} 超时"),
        ))
    })??;
    Ok(raced)
}

/// 带有节点专属出站网卡/路由标记的多地址竞速 TCP 拨号
pub async fn dial_tcp_multi_with_opts(
    host: &str,
    port: u16,
    budget: Duration,
    opts: Option<&SocketOpts>,
) -> Result<tokio::net::TcpStream> {
    use std::net::{IpAddr, SocketAddr};
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let tcp = dial_single_addr_hedged(addr, host, port, budget, opts).await?;
        tune(&tcp);
        return Ok(tcp);
    }
    let addrs = resolve_node_addrs_with_opts(host, port, opts).await?;
    if addrs.len() == 1 {
        let tcp = dial_single_addr_hedged(addrs[0], host, port, budget, opts).await?;
        tune(&tcp);
        return Ok(tcp);
    }
    dial_addrs_multi_with_opts(&addrs, host, port, budget, opts).await
}

/// 节点服务器域名 → 地址列表（内置 DNS 的答案排在前面）。
/// TCP 拨号与 QUIC / UDP 类出站（hysteria / tuic / ss UDP）共用：只走系统解析的话，
/// 开着 TUN + Fake-IP 时（本内核或别的客户端）拿到的是 198.18.x.x 这类假地址，绑定物理网卡后发出去就是黑洞。
pub async fn resolve_node_addrs(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>> {
    resolve_node_addrs_with_opts(host, port, None).await
}

/// 带节点专属选项（含 `ip-version`）的节点地址解析。
pub async fn resolve_node_addrs_with_opts(
    host: &str,
    port: u16,
    opts: Option<&SocketOpts>,
) -> Result<Vec<std::net::SocketAddr>> {
    use std::net::{IpAddr, SocketAddr};
    use vp_common::IpVersion;

    if let Ok(ip) = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let scoped = current_socket_opts();
    let ip_version = opts
        .and_then(|o| o.ip_version)
        .or_else(|| scoped.as_ref().and_then(|o| o.ip_version));

    let mut addrs: Vec<SocketAddr> = Vec::new();
    // 1) 优先内置纯 UDP DNS（default-nameserver + 内存缓存）：微秒级并发，绝不走 DoH TLS 握手
    if let Some((resolver, global_ipv6)) = global_node_resolver() {
        match ip_version {
            Some(IpVersion::Ipv4) => {
                if let Ok(ips) = resolver.resolve_node_domain(host, false).await {
                    addrs.extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)));
                }
            }
            Some(IpVersion::Ipv6) => {
                if let Ok(ips) = resolver.resolve_node_domain(host, true).await {
                    addrs.extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)));
                }
            }
            Some(IpVersion::Dual | IpVersion::Ipv4Prefer | IpVersion::Ipv6Prefer) => {
                let (r4, r6) = tokio::join!(
                    resolver.resolve_node_domain(host, false),
                    resolver.resolve_node_domain(host, true)
                );
                if let Ok(ips) = r6 {
                    addrs.extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)));
                }
                if let Ok(ips) = r4 {
                    addrs.extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)));
                }
            }
            None => match global_ipv6 {
                true => {
                    // ipv6 开启时节点域名仍可能是纯 A 记录（仅 IPv4 接入点）；
                    // 并发查 A 与 AAAA，避免 AAAA 为空时退回系统 DNS 拿到宿主 TUN Fake-IP。
                    let (r4, r6) = tokio::join!(
                        resolver.resolve_node_domain(host, false),
                        resolver.resolve_node_domain(host, true)
                    );
                    if let Ok(ips) = r6 {
                        addrs.extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)));
                    }
                    if let Ok(ips) = r4 {
                        addrs.extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)));
                    }
                }
                false => match resolver.resolve_node_domain(host, false).await {
                    Ok(ips) if !ips.is_empty() => {
                        addrs.extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, port)));
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::debug!("节点域名 {host} 内置 UDP DNS 未命中，回退系统解析: {e}");
                    }
                },
            },
        }
        if let Some(iv) = ip_version {
            addrs = iv.filter_and_sort_addrs(addrs);
        }
    }

    // 2) 仅在内置 DNS 未配置或未解析到满足策略的地址时，回退至系统解析（过滤 198.18.0.0/15 Fake-IP）
    if addrs.is_empty() {
        match tokio::net::lookup_host((host, port)).await {
            Ok(it) => {
                let mut saw_fake_ip = false;
                for sa in it {
                    let is_fake = matches!(sa.ip(), IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                        || vp_dns::get_global_fake_ip_pool()
                            .is_some_and(|pool| pool.contains(sa.ip()));
                    if is_fake {
                        saw_fake_ip = true;
                    } else {
                        addrs.push(sa);
                    }
                }
                if addrs.is_empty() && saw_fake_ip {
                    return Err(vp_common::Error::Dns(format!(
                        "解析 {host} 仅返回 Fake-IP（198.18.x.x），已忽略以防 TUN 环路黑洞"
                    )));
                }
            }
            Err(e) if addrs.is_empty() => {
                return Err(vp_common::Error::Dns(format!("解析 {host} 失败: {e}")));
            }
            Err(_) => {}
        }
        if let Some(iv) = ip_version {
            addrs = iv.filter_and_sort_addrs(addrs);
        }
    }

    let mut seen = std::collections::HashSet::new();
    addrs.retain(|a| seen.insert(*a));
    if addrs.is_empty() {
        return Err(match ip_version {
            Some(iv) => vp_common::Error::Dns(format!(
                "解析 {host} 未得到满足 ip-version={} 的地址",
                iv.as_str()
            )),
            None => vp_common::Error::Dns(format!("解析 {host} 未得到任何地址")),
        });
    }
    Ok(match ip_version {
        Some(IpVersion::Dual) | None => interleave_rfc8305(addrs),
        Some(_) => addrs,
    })
}

/// Happy Eyeballs 式错峰间隔（RFC 8305 建议 250ms）
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// 多地址错峰竞速：第 i 个地址晚 i×stagger（最多 4 档）启动，先成功者胜、其余随之丢弃；
/// 全部失败返回最后一个错误。QUIC 类出站（hysteria / hysteria2 / tuic）用它，避免只试第一个
/// 解析结果——那个地址的 UDP 不通时整个节点就不可用，而 TCP 拨号早已多地址竞速。
/// 在调用方任务内并发轮询、不 spawn：task-local 的出站套接字选项（interface-name 等）照常生效。
pub async fn race_addrs<T, F, Fut>(
    addrs: &[std::net::SocketAddr],
    stagger: Duration,
    connect: F,
) -> Result<T>
where
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    use std::task::Poll;
    let mut futs: Vec<_> = addrs
        .iter()
        .enumerate()
        .map(|(i, &addr)| {
            let fut = connect(addr);
            let delay = stagger * (i as u32).min(4);
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                fut.await
            })
        })
        .collect();
    let mut last_err = None;
    std::future::poll_fn(|cx| {
        let mut i = 0;
        while i < futs.len() {
            match futs[i].as_mut().poll(cx) {
                Poll::Ready(Ok(v)) => return Poll::Ready(Ok(v)),
                Poll::Ready(Err(e)) => {
                    tracing::debug!("多地址竞速: 一个地址失败: {e}");
                    last_err = Some(e);
                    drop(futs.swap_remove(i));
                }
                Poll::Pending => i += 1,
            }
        }
        if futs.is_empty() {
            Poll::Ready(Err(last_err.take().unwrap_or_else(|| {
                vp_common::Error::Addr("没有可连接的地址".into())
            })))
        } else {
            Poll::Pending
        }
    })
    .await
}

/// 对既定地址列表竞速拨号（[`dial_tcp_multi`] 的核心，独立出来便于测试）。
pub async fn dial_addrs_multi(
    addrs: &[std::net::SocketAddr],
    host: &str,
    port: u16,
    budget: Duration,
) -> Result<tokio::net::TcpStream> {
    dial_addrs_multi_with_opts(addrs, host, port, budget, None).await
}

/// 带有节点专属出站网卡/路由标记的地址列表竞速拨号
pub async fn dial_addrs_multi_with_opts(
    addrs: &[std::net::SocketAddr],
    host: &str,
    port: u16,
    budget: Duration,
    opts: Option<&SocketOpts>,
) -> Result<tokio::net::TcpStream> {
    const STAGGER: Duration = Duration::from_millis(150);
    let total = addrs.len();
    let mut tasks: tokio::task::JoinSet<(
        std::net::SocketAddr,
        std::io::Result<tokio::net::TcpStream>,
    )> = tokio::task::JoinSet::new();
    let opts_owned = opts.cloned().or_else(current_socket_opts);
    for (idx, addr) in addrs.iter().enumerate() {
        let addr = *addr;
        let delay = STAGGER * (idx as u32).min(4);
        let opts_task = opts_owned.clone();
        tasks.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let res = connect_tcp_stream_with_opts(addr, opts_task.as_ref()).await;
            (addr, res)
        });
    }

    let mut failed = 0usize;
    let mut last_err: Option<std::io::Error> = None;
    let winner = tokio::time::timeout(budget, async {
        while let Some(res) = tasks.join_next().await {
            match res {
                Ok((addr, Ok(tcp))) => return Some((addr, tcp)),
                Ok((addr, Err(e))) => {
                    tracing::debug!("竞速拨号 {addr} 失败: {e}");
                    failed += 1;
                    last_err = Some(e);
                }
                Err(_) => {
                    // 拨号任务 panic：按失败处理，继续等其余地址
                    failed += 1;
                }
            }
        }
        None
    })
    .await;

    match winner {
        Ok(Some((addr, tcp))) => {
            tasks.abort_all();
            tracing::debug!(
                "竞速拨号 {host}:{port} 经 {addr} 建立连接（{failed}/{total} 个地址此前失败）"
            );
            tune(&tcp);
            Ok(tcp)
        }
        Ok(None) => {
            let detail = last_err
                .as_ref()
                .map(|e| format!("，最后错误: {e}"))
                .unwrap_or_default();
            Err(vp_common::Error::Io(std::io::Error::other(format!(
                "连接 {host}:{port} 失败：{total} 个地址均不可达{detail}"
            ))))
        }
        Err(_) => {
            tasks.abort_all();
            Err(vp_common::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("连接 {host}:{port} 超时（{failed}/{total} 个地址已失败）"),
            )))
        }
    }
}

async fn dial_once(
    server_host: &str,
    server_port: u16,
    cfg: &TransportConfig,
    tcp_budget: Duration,
    hs_budget: Duration,
) -> Result<Box<dyn ProxyStream>> {
    let tcp = dial_tcp_multi_with_opts(
        server_host,
        server_port,
        tcp_budget,
        cfg.socket_opts.as_ref(),
    )
    .await?;
    tokio::time::timeout(hs_budget, wrap_transport(Box::new(tcp), server_host, cfg))
        .await
        .map_err(|_| {
            vp_common::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("连接 {server_host}:{server_port} 传输层握手超时"),
            ))
        })?
}

fn is_transient_dial_error(err: &vp_common::Error) -> bool {
    match err {
        vp_common::Error::Io(io_err) => {
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) {
                return true;
            }
            let msg = io_err.to_string();
            // 仅重拨传输层握手超时/TLS/WS 瞬断，避免对已跑完双 SYN 竞速的 6s TCP 黑洞超时再叠加 12s+
            (io_err.kind() == std::io::ErrorKind::TimedOut && msg.contains("传输层握手超时"))
                || msg.contains("TLS 握手失败")
                || msg.contains("tls handshake")
                || msg.contains("握手响应中断")
        }
        _ => {
            let msg = err.to_string();
            msg.contains("传输层握手超时")
                || msg.contains("握手响应中断")
                || msg.contains("TLS 握手失败")
                || msg.contains("tls handshake")
                || msg.contains("握手期对端关闭")
        }
    }
}

/// 拨号：TCP → 传输层封装（wrap_transport），附带握手预算超时、ECH/uTLS 自动回退与瞬断单次重拨
pub async fn dial(
    server_host: &str,
    server_port: u16,
    cfg: &TransportConfig,
) -> Result<Box<dyn ProxyStream>> {
    const TCP_BUDGET: Duration = Duration::from_secs(6);
    const HS_BUDGET: Duration = Duration::from_secs(8);

    match dial_once(server_host, server_port, cfg, TCP_BUDGET, HS_BUDGET).await {
        Ok(s) => Ok(s),
        // ECH 被服务端拒绝或握手期丢包超时：底层流已废弃，换新连接重拨并退回普通 TLS（绝不误判 TCP 超时）
        Err(e)
            if e.to_string().contains("ECH_REJECTED_FALLBACK")
                || (cfg.ech.is_some() && e.to_string().contains("传输层握手超时")) =>
        {
            tls::note_ech_rejected(server_host);
            for _ in 0..2 {
                match dial_once(server_host, server_port, cfg, TCP_BUDGET, HS_BUDGET).await {
                    Err(e2) if e2.to_string().contains("ECH_REJECTED_FALLBACK") => continue,
                    other => return other,
                }
            }
            Err(e)
        }
        // uTLS 对某些老站/TLS1.2/HRR 不兼容时，平滑标记回退到标准 rustls 并立即重拨
        Err(e) if e.to_string().contains("UTLS_RUSTLS_FALLBACK") => {
            tracing::warn!(
                "uTLS 握手失败，节点 {server_host}:{server_port} 回退至 rustls 标准栈: {e}"
            );
            note_utls_fallback_for_cfg(server_host, cfg);
            match dial_once(server_host, server_port, cfg, TCP_BUDGET, HS_BUDGET).await {
                Err(e2) if is_transient_dial_error(&e2) => {
                    dial_once(server_host, server_port, cfg, TCP_BUDGET, HS_BUDGET).await
                }
                other => other,
            }
        }
        // 瞬时丢包超时 / 首包握手复位：自动清理重拨一次，抑制偶发断连
        Err(e) if is_transient_dial_error(&e) => {
            tracing::debug!("节点 {server_host}:{server_port} 建链瞬断 ({e})，自动重拨 1 次");
            dial_once(server_host, server_port, cfg, TCP_BUDGET, HS_BUDGET).await
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 第一个地址一直不通（UDP 被丢弃时 QUIC 握手就是这样挂着）时，后面的地址要能顶上
    #[tokio::test]
    async fn race_addrs_falls_back_to_later_address() {
        use std::net::SocketAddr;
        let a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let won = tokio::time::timeout(
            Duration::from_secs(2),
            race_addrs(&[a, b], Duration::from_millis(10), |addr| async move {
                if addr == a {
                    std::future::pending::<Result<SocketAddr>>().await
                } else {
                    Ok(addr)
                }
            }),
        )
        .await
        .expect("不应等第一个地址")
        .unwrap();
        assert_eq!(won, b);

        let all_fail = race_addrs(&[a, b], Duration::from_millis(10), |addr| async move {
            Err::<(), _>(vp_common::Error::Addr(format!("{addr} 不可达")))
        })
        .await;
        assert!(all_fail.is_err());
    }

    #[tokio::test]
    async fn dial_plain_tcp() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 2];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(b"ok").await.unwrap();
        });
        let mut c = dial("127.0.0.1", addr.port(), &TransportConfig::default())
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        c.write_all(b"hi").await.unwrap();
        let mut b = [0u8; 2];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn test_bind_tcp_listener_with_tuning() {
        set_global_tuning(131072, 131072, true, 45, false, true, true);
        let listener = bind_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let local_addr = listener.local_addr().unwrap();
        assert_ne!(local_addr.port(), 0);

        let cli = tokio::net::TcpStream::connect(local_addr).await.unwrap();
        tune(&cli);
        let (srv, _) = listener.accept().await.unwrap();
        tune(&srv);
    }

    #[tokio::test]
    async fn dial_tcp_multi_single_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
        });
        let c = dial_tcp_multi("127.0.0.1", addr.port(), Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(c.peer_addr().unwrap().port(), addr.port());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dial_tcp_multi_races_around_dead_address() {
        // 首位放一个已关闭的失效地址（模拟被污染/失效的 A 记录），
        // 竞速应绕过它从活地址建立连接，而不是被它阻断。
        let dead_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = dead_lis.local_addr().unwrap();
        drop(dead_lis);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
        });
        let c = dial_addrs_multi(
            &[dead, live],
            "race.test",
            live.port(),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
        assert_eq!(c.peer_addr().unwrap(), live);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dial_tcp_multi_reports_failure_when_all_dead() {
        let dead_lis = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = dead_lis.local_addr().unwrap();
        drop(dead_lis);
        let res = dial_addrs_multi(
            &[dead],
            "dead.test",
            dead.port(),
            Duration::from_millis(700),
        )
        .await;
        assert!(res.is_err(), "全失效地址应当失败: {res:?}");
    }

    #[test]
    fn test_detect_default_physical_interface() {
        #[cfg(windows)]
        {
            let if_idx = detect_default_physical_interface();
            assert!(if_idx.is_some(), "应当能检测到默认物理网卡");
            let idx = if_idx.unwrap();
            assert!(idx > 0);
            assert_ne!(idx, 82, "绝不能匹配到 vpcore-tun 自身");
        }
    }

    /// 回归测试（TUN 防回环）：绑卡拨号的源地址必须是物理网卡自己的 IP。
    /// 回归背景：TUN auto-route 下，"只设 IP_UNICAST_IF 不显式 bind 源 IP"的套接字，
    /// Windows 的源地址/路由选择仍按路由表走（即 TUN 自身 198.18.0.1），DNS 上游与
    /// 节点拨号全部流回自己形成回环 —— 表现为 TUN 开启后整机断网。修复 = UNICAST_IF
    /// + 源 IP 显式绑定（vp_dns::bind_tcp_socket_to_interface）。
    #[tokio::test]
    async fn bound_dial_source_must_be_physical_ip() {
        #[cfg(windows)]
        {
            let Some(if_idx) = detect_default_physical_interface() else {
                return; // 无多网卡环境跳过
            };
            let Some(expect_ip) = vp_dns::interface_ipv4(if_idx) else {
                return;
            };
            let addr: std::net::SocketAddr = "223.5.5.5:443".parse().unwrap();

            let prev = get_bind_interface_index();
            set_bind_interface_index(if_idx);
            let stream = vp_dns::connect_tcp_bound(addr)
                .await
                .expect("绑卡拨号应成功");
            let local = stream.local_addr().unwrap();
            // 还原全局绑定状态，避免污染并行测试
            set_bind_interface_index(prev.unwrap_or(0));
            assert_eq!(
                local.ip(),
                std::net::IpAddr::V4(expect_ip),
                "绑卡拨号的源地址必须是物理网卡 {if_idx} 的 IP {expect_ip}"
            );
        }
    }

    #[test]
    fn parse_reality_config_formats() {
        use base64::Engine;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

        let raw_pk = [42u8; 32];
        let b64_url = URL_SAFE_NO_PAD.encode(raw_pk);
        let b64_std = STANDARD.encode(raw_pk);
        let hex_pk = raw_pk
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        // 1. URL_SAFE_NO_PAD (Xray / sing-box 标准)
        let cfg1 =
            parse_reality_config(&b64_url, Some("0123456789abcdef"), Some("/".into())).unwrap();
        assert_eq!(cfg1.public_key, raw_pk);
        assert_eq!(
            cfg1.short_id,
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert_eq!(cfg1.spider_x.as_deref(), Some("/"));

        // 2. STANDARD Base64
        let cfg2 = parse_reality_config(&b64_std, Some("1234"), None).unwrap();
        assert_eq!(cfg2.public_key, raw_pk);
        assert_eq!(cfg2.short_id, [0x12, 0x34, 0, 0, 0, 0, 0, 0]);
        assert_eq!(cfg2.spider_x, None);

        // 3. Hex 64 字符
        let cfg3 = parse_reality_config(&hex_pk, None, None).unwrap();
        assert_eq!(cfg3.public_key, raw_pk);
        assert_eq!(cfg3.short_id, [0u8; 8]);

        // 4. 异常输入校验
        assert!(parse_reality_config("short", None, None).is_err());
        assert!(parse_reality_config(&b64_url, Some("not_hex"), None).is_err());
        assert!(parse_reality_config(&b64_url, Some("0123456789abcdef0123"), None).is_err()); // 超过 8 字节
    }
}
