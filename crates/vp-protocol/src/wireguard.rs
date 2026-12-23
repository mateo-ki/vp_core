//! WireGuard 出站：boringtun 噪声协议 + ip_stack (smoltcp) 用户态 TCP/UDP 栈。
//!
//! 架构：一个 WgCore 对应一条 WireGuard 隧道（UDP socket + Tunn 噪声状态机），
//! 后台任务负责握手维护、encapsulate/decapsulate 与 smoltcp Interface 轮询；
//! 每条应用层连接映射为隧道内一个 TCP 或 UDP 会话，支持纯 IPv4、纯 IPv6 及双栈隧道，
//! 并支持通过 `ip-version` 控制外层节点域名及隧道内目标域名的 IP 协议族。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use base64::Engine;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use vp_common::{DstAddr, Error, Host, IpVersion, Result};
use vp_config::WgCfg;
use vp_core::{Outbound, PacketConn, ProxyStream, Session};
use vp_dns::Resolver;

use crate::ip_stack::{
    Cmd, IpStackPacketConn, IpStackTcpStream, MTU, SessionInner, SharedQueues,
    stack_task_with_addrs,
};

static WG_INDEX_SEQ: AtomicU32 = AtomicU32::new(1);

// ---------------------------------------------------------------------------
// 隧道核心
// ---------------------------------------------------------------------------

/// WireGuard 隧道核心（一条隧道一个实例，可被多个出站引用）。
pub struct WgCore {
    cmd_tx: mpsc::Sender<Cmd>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    server: String,
    port: u16,
}

impl WgCore {
    /// 建立隧道（同步签名：外层域名解析、UDP 绑定/连接与握手均在后台任务内完成，
    /// 以便在非 async 的 build_outbound 中调用）。
    #[allow(clippy::too_many_arguments)]
    pub fn connect_udp(
        server: &str,
        port: u16,
        private_key_b64: &str,
        peer_public_key_b64: &str,
        preshared_key_b64: Option<&str>,
        persistent_keepalive: Option<u16>,
        local_v4: Option<Ipv4Addr>,
        local_v6: Option<Ipv6Addr>,
        mtu: Option<u16>,
        socket_opts: Option<vp_transport::SocketOpts>,
    ) -> Result<Arc<WgCore>> {
        use boringtun::noise::Tunn;
        use boringtun::x25519::{PublicKey, StaticSecret};

        if local_v4.is_none() && local_v6.is_none() {
            return Err(Error::Config(
                "wireguard 必须至少配置一个合法的 ip 或 ipv6 隧道地址".into(),
            ));
        }

        let decode32 = |s: &str, what: &str| -> Result<[u8; 32]> {
            let v = base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .map_err(|e| Error::Config(format!("wireguard {what} base64: {e}")))?;
            let n = v.len();
            v.try_into()
                .map_err(|_| Error::Config(format!("wireguard {what} 长度应为 32 字节，得到 {n}")))
        };
        let sk = StaticSecret::from(decode32(private_key_b64, "private-key")?);
        let peer = PublicKey::from(decode32(peer_public_key_b64, "public-key")?);
        let psk = match preshared_key_b64 {
            Some(k) => Some(decode32(k, "pre-shared-key")?),
            None => None,
        };
        let index = WG_INDEX_SEQ.fetch_add(1, Ordering::Relaxed);
        let tunn = Tunn::new(sk, peer, psk, persistent_keepalive, index, None)
            .map_err(|e| Error::Config(format!("wireguard 初始化: {e}")))?;

        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(16);
        let core = Arc::new(WgCore {
            cmd_tx,
            local_v4,
            local_v6,
            server: server.to_string(),
            port,
        });

        let server_owned = server.to_string();
        let min_mtu = if local_v6.is_some() { 1280 } else { 576 };
        let stack_mtu = mtu
            .map(|m| m as usize)
            .unwrap_or(MTU as usize)
            .clamp(min_mtu, 1500);
        let q = Arc::new(SharedQueues::new());
        let tunn = Arc::new(std::sync::Mutex::new(tunn));
        let q_stack = q.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = wire_supervision_loop(server_owned, port, socket_opts, tunn, q) => {}
                _ = stack_task_with_addrs(cmd_rx, q_stack, local_v4, local_v6, stack_mtu) => {}
            }
        });
        Ok(core)
    }
}

async fn wire_supervision_loop(
    server_owned: String,
    port: u16,
    socket_opts: Option<vp_transport::SocketOpts>,
    tunn: Arc<std::sync::Mutex<boringtun::noise::Tunn>>,
    q: Arc<SharedQueues>,
) {
    let mut backoff = std::time::Duration::from_millis(200);
    loop {
        let dial_fut = async {
            let addrs = vp_transport::resolve_node_addrs_with_opts(
                &server_owned,
                port,
                socket_opts.as_ref(),
            )
            .await?;
            let mut last_err: Option<std::io::Error> = None;
            for target in addrs {
                let bind_addr: SocketAddr = if target.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                };
                match vp_transport::create_udp_socket(bind_addr) {
                    Ok(sock) => match sock.connect(target).await {
                        Ok(()) => {
                            debug!("wireguard 底层 UDP 已连接至 {target} (bind={bind_addr})");
                            return Ok::<tokio::net::UdpSocket, Error>(sock);
                        }
                        Err(e) => last_err = Some(e),
                    },
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.map(Error::Io).unwrap_or_else(|| {
                Error::Addr(format!("wireguard 无可连接地址: {server_owned}:{port}"))
            }))
        };

        let udp_res = match socket_opts.clone() {
            Some(opts) => {
                vp_transport::CURRENT_SOCKET_OPTS
                    .scope(Some(opts), dial_fut)
                    .await
            }
            None => dial_fut.await,
        };

        match udp_res {
            Ok(udp) => {
                backoff = std::time::Duration::from_millis(200);
                let udp = Arc::new(udp);
                wire_task(udp, tunn.clone(), q.clone()).await;
            }
            Err(e) => {
                warn!("wireguard 隧道初始化失败 ({server_owned}:{port}): {e}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(std::time::Duration::from_secs(10));
            }
        }
    }
}

/// UDP IO 任务：recv → decapsulate → rx 队列；tx 队列 → encapsulate → send；握手维护。
async fn wire_task(
    udp: Arc<tokio::net::UdpSocket>,
    tunn: Arc<std::sync::Mutex<boringtun::noise::Tunn>>,
    q: Arc<SharedQueues>,
) {
    use boringtun::noise::TunnResult;
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut timer_tick = tokio::time::interval(std::time::Duration::from_millis(250));
    timer_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut udp_buf = vec![0u8; 65535];
    let mut enc_buf = vec![0u8; 65535];

    // 启动即发起首轮握手，后续重传/重协商/保活交由 boringtun::Tunn::update_timers 状态机驱动
    let init_pkt = {
        let mut buf = [0u8; 148];
        let mut tunn = tunn.lock().unwrap();
        match tunn.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(pkt) => Some(pkt.to_vec()),
            _ => None,
        }
    };
    if let Some(pkt) = init_pkt {
        debug!("wireguard 发送握手初始化包 {}B", pkt.len());
        let _ = udp.send(&pkt).await;
    }

    let mut last_reinit: Option<std::time::Instant> = None;

    loop {
        tokio::select! {
            r = udp.recv(&mut udp_buf) => {
                match r {
                    Ok(n) => {
                        let pkt_type = udp_buf.first().copied().unwrap_or(0);
                        debug!("wireguard udp recv {n}B msg_type={pkt_type}");
                        let src = udp.peer_addr().ok().map(|a| a.ip());
                        // 锁内完成解包，产出待发送/待入栈的包；发送在锁外 await
                        let (mut to_net, mut to_stack) = (Vec::new(), Vec::new());
                        {
                            let mut tunn = tunn.lock().unwrap();
                            let mut res = tunn.decapsulate(src, &udp_buf[..n], &mut enc_buf);
                            loop {
                                match res {
                                    TunnResult::WriteToNetwork(packet) => {
                                        debug!(
                                            "wireguard decapsulate -> WriteToNetwork {}B type={}",
                                            packet.len(),
                                            packet.first().copied().unwrap_or(0)
                                        );
                                        to_net.push(packet.to_vec());
                                    }
                                    TunnResult::WriteToTunnelV4(packet, _) => {
                                        debug!("wireguard decapsulate -> WriteToTunnelV4 {}B", packet.len());
                                        to_stack.push(packet.to_vec());
                                    }
                                    TunnResult::WriteToTunnelV6(packet, _) => {
                                        debug!("wireguard decapsulate -> WriteToTunnelV6 {}B", packet.len());
                                        to_stack.push(packet.to_vec());
                                    }
                                    TunnResult::Done => break,
                                    TunnResult::Err(e) => {
                                        let r_idx = if n >= 8 {
                                            u32::from_le_bytes(udp_buf[4..8].try_into().unwrap_or([0; 4]))
                                        } else {
                                            0
                                        };
                                        warn!(
                                            "wireguard decapsulate (len={n}, msg_type={pkt_type}, receiver_idx={r_idx}): {e:?}"
                                        );
                                        if matches!(
                                            e,
                                            boringtun::noise::errors::WireGuardError::NoCurrentSession
                                        ) && last_reinit.is_none_or(|t| {
                                            t.elapsed() >= std::time::Duration::from_secs(1)
                                        }) {
                                            let mut reinit_buf = [0u8; 148];
                                            if let TunnResult::WriteToNetwork(pkt) =
                                                tunn.format_handshake_initiation(&mut reinit_buf, false)
                                            {
                                                debug!(
                                                    "wireguard NoCurrentSession 触发快速重握手 {}B",
                                                    pkt.len()
                                                );
                                                to_net.push(pkt.to_vec());
                                                last_reinit = Some(std::time::Instant::now());
                                            }
                                        }
                                        break;
                                    }
                                }
                                // WriteToNetwork 后需以空包续调（cookie/排队包），直至 Done
                                res = tunn.decapsulate(None, &[], &mut enc_buf);
                            }
                        }
                        for p in to_net {
                            let _ = udp.send(&p).await;
                        }
                        {
                            let mut rx = q.rx.lock().unwrap();
                            for p in to_stack {
                                rx.push_back(p);
                            }
                        }
                    }
                    Err(e) => {
                        warn!("wireguard udp recv: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                }
            }
            _ = q.notify_tx.notified() => {
                flush_encapsulate_tx(&udp, &tunn, &q).await;
            }
            _ = timer_tick.tick() => {
                let timer_pkt = {
                    let mut buf = [0u8; 256];
                    let mut tunn = tunn.lock().unwrap();
                    match tunn.update_timers(&mut buf) {
                        TunnResult::WriteToNetwork(pkt) => Some(pkt.to_vec()),
                        TunnResult::Err(e) => {
                            debug!("wireguard update_timers: {e:?}");
                            None
                        }
                        _ => None,
                    }
                };
                if let Some(pkt) = timer_pkt {
                    debug!(
                        "wireguard 定时器发包 {}B type={}",
                        pkt.len(),
                        pkt.first().copied().unwrap_or(0)
                    );
                    let _ = udp.send(&pkt).await;
                }
            }
            _ = tick.tick() => {
                flush_encapsulate_tx(&udp, &tunn, &q).await;
            }
        }
    }
}

async fn flush_encapsulate_tx(
    udp: &tokio::net::UdpSocket,
    tunn: &std::sync::Mutex<boringtun::noise::Tunn>,
    q: &SharedQueues,
) {
    use boringtun::noise::TunnResult;
    // tx 队列 → encapsulate → UDP（每包一次；encapsulate 不像
    // decapsulate 那样需要空包续调——空 src 会被当作 keepalive 无限产出）
    let to_send = {
        let mut tunn = tunn.lock().unwrap();
        let mut enc = vec![0u8; 65535];
        let mut to_send = Vec::new();
        let mut txq = q.tx.lock().unwrap();
        while let Some(pkt) = txq.pop_front() {
            match tunn.encapsulate(&pkt, &mut enc) {
                TunnResult::WriteToNetwork(p) => to_send.push(p.to_vec()),
                TunnResult::Done => {}
                TunnResult::Err(e) => {
                    warn!("wireguard encapsulate: {e:?}");
                }
                _ => {}
            }
        }
        to_send
    };
    for p in to_send {
        if let Err(e) = udp.send(&p).await {
            warn!("wireguard udp send {}B: {e}", p.len());
        }
    }
}

// ---------------------------------------------------------------------------
// 出站
// ---------------------------------------------------------------------------

pub struct WgOutbound {
    name: Arc<str>,
    core: Arc<WgCore>,
    resolver: Arc<Resolver>,
    ip_version: Option<IpVersion>,
    udp: bool,
}

impl WgOutbound {
    pub fn new_named(name: &str, cfg: &WgCfg, resolver: Arc<Resolver>) -> Result<Self> {
        Self::new_named_with_opts(name, cfg, resolver, None, None)
    }

    pub fn new_named_with_opts(
        name: &str,
        cfg: &WgCfg,
        resolver: Arc<Resolver>,
        ip_version: Option<IpVersion>,
        socket_opts: Option<vp_transport::SocketOpts>,
    ) -> Result<Self> {
        let _ = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::Config("wireguard 出站必须在 tokio 运行时内构建".to_string()))?;
        let (local_v4, local_v6) = cfg.resolve_local_addrs()?;
        let mut effective_opts = socket_opts.unwrap_or_default();
        if effective_opts.ip_version.is_none() {
            effective_opts.ip_version = ip_version;
        }
        let core_opts = (effective_opts.interface_name.is_some()
            || effective_opts.routing_mark.is_some()
            || effective_opts.ip_version.is_some())
        .then_some(effective_opts);
        let core = WgCore::connect_udp(
            &cfg.server,
            cfg.port,
            &cfg.private_key,
            &cfg.public_key,
            cfg.pre_shared_key.as_deref(),
            cfg.persistent_keepalive,
            local_v4,
            local_v6,
            cfg.mtu,
            core_opts,
        )?;
        Ok(WgOutbound {
            name: name.into(),
            core,
            resolver,
            ip_version,
            udp: cfg.udp,
        })
    }

    fn effective_family_bounds(&self) -> Result<(bool, bool)> {
        let has_v4 = self.core.local_v4.is_some();
        let has_v6 = self.core.local_v6.is_some();
        let allow_v4 = has_v4 && self.ip_version.is_none_or(|v| v.allows_v4());
        let allow_v6 = has_v6 && self.ip_version.is_none_or(|v| v.allows_v6());
        if !allow_v4 && !allow_v6 {
            return Err(Error::Config(
                "wireguard 隧道地址族与节点 ip-version 策略不兼容".into(),
            ));
        }
        Ok((allow_v4, allow_v6))
    }

    async fn resolve(&self, dst: &DstAddr) -> Result<SocketAddr> {
        let (allow_v4, allow_v6) = self.effective_family_bounds()?;
        let filter_addrs = |addrs: Vec<SocketAddr>| -> Vec<SocketAddr> {
            let filtered: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|a| (a.is_ipv4() && allow_v4) || (a.is_ipv6() && allow_v6))
                .collect();
            match self.ip_version {
                Some(iv) => iv.filter_and_sort_addrs(filtered),
                None => filtered,
            }
        };

        match &dst.host {
            Host::Ip(ip) => {
                if ip.is_ipv4() && self.core.local_v4.is_none() {
                    return Err(Error::Config(
                        "wireguard 未配置 ip (IPv4) 隧道地址，无法连接 IPv4 目标".into(),
                    ));
                }
                if ip.is_ipv6() && self.core.local_v6.is_none() {
                    return Err(Error::Config(
                        "wireguard 未配置 ipv6 隧道地址，无法连接 IPv6 目标".into(),
                    ));
                }
                Ok(SocketAddr::new(*ip, dst.port))
            }
            Host::Domain(domain) => {
                let mut candidates: Vec<SocketAddr> = Vec::new();
                let mut nxdomain = false;
                let collect_res = |res: Result<Arc<Vec<IpAddr>>>,
                                   candidates: &mut Vec<SocketAddr>,
                                   nxdomain: &mut bool| {
                    match res {
                        Ok(ips) => candidates
                            .extend(ips.iter().copied().map(|ip| SocketAddr::new(ip, dst.port))),
                        Err(Error::DnsCode(3)) => *nxdomain = true,
                        Err(Error::Dns(ref msg)) if msg.contains("NXDOMAIN") => *nxdomain = true,
                        Err(_) => {}
                    }
                };
                match (allow_v4, allow_v6) {
                    (true, true) => {
                        let (r4, r6) = tokio::join!(
                            self.resolver.resolve_domain(domain, false),
                            self.resolver.resolve_domain(domain, true)
                        );
                        if matches!(self.ip_version, Some(IpVersion::Ipv6Prefer)) {
                            collect_res(r6, &mut candidates, &mut nxdomain);
                            collect_res(r4, &mut candidates, &mut nxdomain);
                        } else {
                            collect_res(r4, &mut candidates, &mut nxdomain);
                            collect_res(r6, &mut candidates, &mut nxdomain);
                        }
                    }
                    (false, true) => {
                        collect_res(
                            self.resolver.resolve_domain(domain, true).await,
                            &mut candidates,
                            &mut nxdomain,
                        );
                    }
                    (true, false) => {
                        collect_res(
                            self.resolver.resolve_domain(domain, false).await,
                            &mut candidates,
                            &mut nxdomain,
                        );
                    }
                    (false, false) => {}
                }

                let mut filtered = filter_addrs(candidates);
                if filtered.is_empty() && !nxdomain {
                    if let Ok(lookup) = tokio::net::lookup_host((domain.as_str(), dst.port)).await {
                        let non_fake: Vec<SocketAddr> =
                            lookup.filter(|a| !is_fake_ip_addr(a.ip())).collect();
                        filtered = filter_addrs(non_fake);
                    }
                }
                filtered
                    .into_iter()
                    .next()
                    .ok_or_else(|| Error::Addr(format!("wireguard 解析 {dst} 无可用地址")))
            }
        }
    }

    fn local_udp_addr_for(&self, target: Option<SocketAddr>, dst: &DstAddr) -> Result<SocketAddr> {
        let prefer_v6 = target
            .map(|a| a.is_ipv6())
            .unwrap_or_else(|| match &dst.host {
                Host::Ip(ip) => ip.is_ipv6(),
                Host::Domain(_) => self.core.local_v4.is_none(),
            });
        if prefer_v6 {
            if let Some(v6) = self.core.local_v6 {
                return Ok(SocketAddr::new(IpAddr::V6(v6), 0));
            }
        }
        if let Some(v4) = self.core.local_v4 {
            return Ok(SocketAddr::new(IpAddr::V4(v4), 0));
        }
        if let Some(v6) = self.core.local_v6 {
            return Ok(SocketAddr::new(IpAddr::V6(v6), 0));
        }
        Err(Error::Config("wireguard 缺少有效隧道地址".into()))
    }
}

#[async_trait::async_trait]
impl Outbound for WgOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn connect_stream(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn ProxyStream>> {
        let saddr = self.resolve(dst).await?;
        debug!("wireguard TCP {} 解析为 {saddr}", dst);
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<SessionInner>();
        self.core
            .cmd_tx
            .send(Cmd::Connect {
                dst: saddr,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Error::Proto("wireguard 隧道任务已退出"))?;
        let (up_rx, down_tx) = reply_rx
            .await
            .map_err(|_| Error::Proto("wireguard 隧道任务已退出"))??;
        Ok(Box::new(IpStackTcpStream::new(up_rx, down_tx)))
    }

    async fn connect_packet(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn PacketConn>> {
        // 隧道内栈只认 IP：会话目标是域名时先按 ip-version / 隧道地址族解析，别把 Fake-IP 塞进 WireGuard
        let fixed = match &dst.host {
            Host::Domain(_) => Some(self.resolve(dst).await?),
            Host::Ip(_) => {
                let _ = self.resolve(dst).await?;
                None
            }
        };
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<SessionInner>();
        self.core
            .cmd_tx
            .send(Cmd::ConnectUdp { reply: reply_tx })
            .await
            .map_err(|_| Error::ProtoMsg("wireguard 隧道任务已退出".into()))?;
        let (up_rx, down_tx) = reply_rx
            .await
            .map_err(|_| Error::ProtoMsg("wireguard 隧道任务已退出".into()))??;
        let local = self.local_udp_addr_for(fixed, dst)?;
        Ok(Box::new(
            IpStackPacketConn::new(up_rx, down_tx, local)
                .with_fixed_dst(fixed)
                .with_allowed_families(self.core.local_v4.is_some(), self.core.local_v6.is_some()),
        ))
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    fn remote_addr(&self) -> Option<(String, u16)> {
        Some((self.core.server.clone(), self.core.port))
    }
}

fn is_fake_ip_addr(ip: IpAddr) -> bool {
    if vp_dns::reverse_fake_ip(ip).is_some() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            (seg[0] & 0xffc0) == 0xfc00 && (seg[1] & 0xc000) == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::noise::{Tunn as ServerTunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use smoltcp::iface::{Config as IfaceConfig, Interface, SocketSet};
    use smoltcp::socket::tcp;
    use smoltcp::time::Instant as SmolInstant;
    use smoltcp::wire::IpCidr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    use crate::ip_stack::{QueueDevice, SOCK_BUF, TICK};

    struct NetDebug;
    static INIT: std::sync::Once = std::sync::Once::new();
    impl log::Log for NetDebug {
        fn enabled(&self, meta: &log::Metadata) -> bool {
            meta.level() <= log::Level::Trace
        }
        fn log(&self, _record: &log::Record) {}
        fn flush(&self) {}
    }
    fn init_log() {
        INIT.call_once(|| {
            let _ = log::set_boxed_logger(Box::new(NetDebug));
            log::set_max_level(log::LevelFilter::Trace);
        });
    }

    const SERVER_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const CLIENT_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const SERVER_TUN_V6: Ipv6Addr = Ipv6Addr::new(0x2a11, 0x06c7, 0x0f06, 0x0060, 0, 0, 0, 1);
    const CLIENT_TUN_V6: Ipv6Addr = Ipv6Addr::new(0x2a11, 0x06c7, 0x0f06, 0x0060, 0, 0, 0, 2);
    const ECHO_PORT: u16 = 9091;

    /// WG 服务端任务：UDP ↔ Tunn(服务端角色) ↔ smoltcp 栈 TCP/UDP echo（支持 V4 与纯 V6）。
    async fn wg_server_task(
        udp: UdpSocket,
        mut tunn: ServerTunn,
        tun_v4: Option<Ipv4Addr>,
        tun_v6: Option<Ipv6Addr>,
    ) {
        let q = Arc::new(SharedQueues::new());
        let mut device = QueueDevice {
            q: q.clone(),
            mtu: MTU as usize,
        };
        let mut config = IfaceConfig::new(smoltcp::wire::HardwareAddress::Ip);
        config.random_seed = 42;
        let mut iface = Interface::new(config, &mut device, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            if let Some(v4) = tun_v4 {
                let _ = addrs.push(IpCidr::Ipv4(smoltcp::wire::Ipv4Cidr::new(v4, 24)));
            }
            if let Some(v6) = tun_v6 {
                let _ = addrs.push(IpCidr::Ipv6(smoltcp::wire::Ipv6Cidr::new(v6, 64)));
            }
        });
        let mut sockets = SocketSet::new(vec![]);
        let mut udp_echo = smoltcp::socket::udp::Socket::new(
            smoltcp::socket::udp::PacketBuffer::new(
                vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 64],
                vec![0u8; SOCK_BUF],
            ),
            smoltcp::socket::udp::PacketBuffer::new(
                vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 64],
                vec![0u8; SOCK_BUF],
            ),
        );
        udp_echo.bind(5353).expect("udp bind");
        let udp_handle = sockets.add(udp_echo);

        let mut echo = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; SOCK_BUF]),
            tcp::SocketBuffer::new(vec![0u8; SOCK_BUF]),
        );
        echo.set_nagle_enabled(false);
        echo.listen(ECHO_PORT).map_err(|_| ()).expect("listen");
        let echo_handle = sockets.add(echo);

        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut ts_ms: i64 = 0;
        let mut udp_buf = vec![0u8; 65535];
        let mut dec_buf = vec![0u8; 65535];
        let mut peer: Option<std::net::SocketAddr> = None;
        loop {
            tokio::select! {
                r = udp.recv_from(&mut udp_buf) => {
                    let Ok((n, from)) = r else { continue };
                    peer = Some(from);
                    let r = tunn.decapsulate(None, &udp_buf[..n], &mut dec_buf);
                    match r {
                        TunnResult::WriteToTunnelV4(pkt, _) => {
                            q.rx.lock().unwrap().push_back(pkt.to_vec());
                        }
                        TunnResult::WriteToNetwork(p) => {
                            let _ = udp.send_to(p, from).await;
                        }
                        TunnResult::WriteToTunnelV6(pkt, _) => q.rx.lock().unwrap().push_back(pkt.to_vec()),
                        TunnResult::Done => {}
                        TunnResult::Err(e) => {
                            warn!("wg server decapsulate: {e:?}");
                        }
                    }
                }
                _ = tick.tick() => {
                    ts_ms += 1;
                    let ts = SmolInstant::from_millis(ts_ms);
                    let _ = iface.poll(ts, &mut device, &mut sockets);
                    let to_send = {
                        let mut txq = q.tx.lock().unwrap();
                        std::mem::take(&mut *txq)
                    };
                    for pkt in to_send {
                        let mut enc = vec![0u8; 65535];
                        if let (TunnResult::WriteToNetwork(p), Some(peer)) =
                            (tunn.encapsulate(&pkt, &mut enc), peer)
                        {
                            let _ = udp.send_to(p, peer).await;
                        }
                    }
                    let sock = sockets.get_mut::<tcp::Socket>(echo_handle);
                    if sock.may_recv() {
                        let mut buf = [0u8; 16 * 1024];
                        if let Ok(n) = sock.recv_slice(&mut buf) {
                            if n > 0 {
                                let _ = sock.send_slice(&buf[..n]);
                            }
                        }
                    }
                    // UDP echo
                    let uecho = sockets.get_mut::<smoltcp::socket::udp::Socket>(udp_handle);
                    let mut ubuf = [0u8; 2048];
                    while let Ok((n, meta)) = uecho.recv_slice(&mut ubuf) {
                        if n == 0 {
                            break;
                        }
                        let _ = uecho.send_slice(&ubuf[..n], meta.endpoint);
                    }
                }
            }
        }
    }

    fn gen_keypair() -> ([u8; 32], [u8; 32], String, String) {
        let mut priv_bytes = [0u8; 32];
        vp_common::rand_bytes(&mut priv_bytes);
        let secret = StaticSecret::from(priv_bytes);
        let public = PublicKey::from(&secret);
        let b64 = |v: &[u8]| base64::engine::general_purpose::STANDARD.encode(v);
        (
            priv_bytes,
            *public.as_bytes(),
            b64(&priv_bytes),
            b64(public.as_bytes()),
        )
    }

    #[tokio::test]
    async fn wg_e2e_loopback() {
        init_log();
        let (server_priv, _, _, server_pub_b64) = gen_keypair();
        let (_, client_pub, client_priv_b64, _) = gen_keypair();

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_port = udp.local_addr().unwrap().port();
        let index = WG_INDEX_SEQ.fetch_add(1, Ordering::Relaxed);
        let server_pub = PublicKey::from(&StaticSecret::from(server_priv));
        let rate_limiter = Arc::new(boringtun::noise::rate_limiter::RateLimiter::new(
            &server_pub,
            1024,
        ));
        let server_tunn = ServerTunn::new(
            StaticSecret::from(server_priv),
            PublicKey::from(client_pub),
            None,
            None,
            index,
            Some(rate_limiter),
        )
        .unwrap();
        tokio::spawn(wg_server_task(udp, server_tunn, Some(SERVER_TUN_IP), None));

        let cfg = WgCfg {
            server: "127.0.0.1".into(),
            port: server_port,
            private_key: client_priv_b64,
            public_key: server_pub_b64,
            pre_shared_key: None,
            persistent_keepalive: None,
            ip: Some(CLIENT_TUN_IP.to_string()),
            ipv6: None,
            udp: true,
            mtu: None,
        };
        let out = WgOutbound::new_named("wg-test", &cfg, Arc::new(Resolver::system())).unwrap();
        let dst = DstAddr::ip(SERVER_TUN_IP.into(), ECHO_PORT);
        let sess = Session::new_tcp("t".into(), None, dst.clone());
        let mut s = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            out.connect_stream(&sess, &dst),
        )
        .await
        .unwrap()
        .expect("wg 连接应成功");

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        s.write_all(b"wg-e2e-ping-16b!").await.unwrap();
        let mut buf = [0u8; 16];
        tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"wg-e2e-ping-16b!");

        let big: Vec<u8> = (0..262_144u32).map(|i| (i % 253) as u8).collect();
        let half = big.len() / 2;
        s.write_all(&big[..half]).await.unwrap();
        let mut echo = vec![0u8; big.len()];
        let mut got = 0;
        s.write_all(&big[half..]).await.unwrap();
        while got < big.len() {
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(5), s.read(&mut echo[got..]))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(n > 0, "echo 中断于 {got}");
            got += n;
        }
        assert_eq!(echo, big, "大数据回显应逐字节一致");

        assert!(out.support_udp());
        let mut conn = out
            .connect_packet(&sess, &dst)
            .await
            .expect("wg UDP 应可用");
        conn.send(&vp_core::stream::UdpPacket {
            src: "0.0.0.0:0".parse().unwrap(),
            dst: SocketAddr::new(SERVER_TUN_IP.into(), 5353),
            data: b"wg-udp-ping".to_vec().into(),
        })
        .await
        .unwrap();
        let pong = tokio::time::timeout(std::time::Duration::from_secs(5), conn.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pong.data.as_ref(), b"wg-udp-ping");
        assert_eq!(pong.src.port(), 5353, "回包源端口应为 5353");
    }

    #[tokio::test]
    async fn wg_ipv6_only_e2e_loopback() {
        init_log();
        let (server_priv, _, _, server_pub_b64) = gen_keypair();
        let (_, client_pub, client_priv_b64, _) = gen_keypair();

        // 若运行环境未启用 IPv6 loopback（如极少数容器），则跳过外层 ::1 绑定测试
        let Ok(udp) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let server_port = udp.local_addr().unwrap().port();
        let index = WG_INDEX_SEQ.fetch_add(1, Ordering::Relaxed);
        let server_pub = PublicKey::from(&StaticSecret::from(server_priv));
        let rate_limiter = Arc::new(boringtun::noise::rate_limiter::RateLimiter::new(
            &server_pub,
            1024,
        ));
        let server_tunn = ServerTunn::new(
            StaticSecret::from(server_priv),
            PublicKey::from(client_pub),
            None,
            None,
            index,
            Some(rate_limiter),
        )
        .unwrap();
        tokio::spawn(wg_server_task(udp, server_tunn, None, Some(SERVER_TUN_V6)));

        let cfg = WgCfg {
            server: "::1".into(),
            port: server_port,
            private_key: client_priv_b64,
            public_key: server_pub_b64,
            pre_shared_key: None,
            persistent_keepalive: None,
            ip: None,
            ipv6: Some(format!("{CLIENT_TUN_V6}/128")),
            udp: true,
            mtu: Some(1280),
        };
        let out = WgOutbound::new_named_with_opts(
            "wg-v6-only",
            &cfg,
            Arc::new(Resolver::system()),
            Some(IpVersion::Ipv6),
            Some(vp_transport::SocketOpts {
                ip_version: Some(IpVersion::Ipv6),
                ..Default::default()
            }),
        )
        .unwrap();

        // 纯 IPv6 WireGuard 应拒绝无本地 IPv4 地址的 IPv4 目标
        let v4_dst = DstAddr::ip("1.1.1.1".parse().unwrap(), 80);
        let v4_sess = Session::new_tcp("t".into(), None, v4_dst.clone());
        assert!(out.connect_stream(&v4_sess, &v4_dst).await.is_err());

        // TCP over 纯 IPv6 WireGuard
        let dst = DstAddr::ip(SERVER_TUN_V6.into(), ECHO_PORT);
        let sess = Session::new_tcp("t".into(), None, dst.clone());
        let mut s = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            out.connect_stream(&sess, &dst),
        )
        .await
        .unwrap()
        .expect("纯 IPv6 wireguard TCP 连接应成功");

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        s.write_all(b"wg-v6-tcp-ping!!").await.unwrap();
        let mut buf = [0u8; 16];
        tokio::time::timeout(std::time::Duration::from_secs(5), s.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"wg-v6-tcp-ping!!");

        // UDP over 纯 IPv6 WireGuard
        let mut conn = out
            .connect_packet(&sess, &dst)
            .await
            .expect("纯 IPv6 wireguard UDP 应可用");
        conn.send(&vp_core::stream::UdpPacket {
            src: "[::]:0".parse().unwrap(),
            dst: SocketAddr::new(SERVER_TUN_V6.into(), 5353),
            data: b"wg-v6-udp-ping".to_vec().into(),
        })
        .await
        .unwrap();
        let pong = tokio::time::timeout(std::time::Duration::from_secs(5), conn.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pong.data.as_ref(), b"wg-v6-udp-ping");
        assert_eq!(pong.src.port(), 5353);

        // 纯 IPv6 WireGuard UDP 发送 IPv4 目标数据报应显式报错（而非静默丢弃）
        let v4_pkt_err = conn
            .send(&vp_core::stream::UdpPacket {
                src: "[::]:0".parse().unwrap(),
                dst: "1.1.1.1:53".parse().unwrap(),
                data: b"x".to_vec().into(),
            })
            .await;
        assert!(v4_pkt_err.is_err());

        // Fake-IP 识别防护（防止 OS DNS 回落把 Fake-IP 注入隧道）
        assert!(is_fake_ip_addr("198.18.0.5".parse().unwrap()));
        assert!(is_fake_ip_addr("fc00::1".parse().unwrap()));
        assert!(!is_fake_ip_addr("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn wg_resolve_honors_ip_version_on_dual_stack_domain() {
        let (_s_priv, _, _, server_pub_b64) = gen_keypair();
        let (_c_priv, _, client_priv_b64, _) = gen_keypair();
        let cfg = WgCfg {
            server: "127.0.0.1".into(),
            port: 51820,
            private_key: client_priv_b64,
            public_key: server_pub_b64,
            pre_shared_key: None,
            persistent_keepalive: None,
            ip: Some("172.16.0.2".into()),
            ipv6: Some("2a11:6c7:f06:60::2".into()),
            udp: true,
            mtu: None,
        };
        let resolver = Arc::new(Resolver::system());
        let out_v6 = WgOutbound::new_named_with_opts(
            "wg-prefer-v6",
            &cfg,
            resolver.clone(),
            Some(IpVersion::Ipv6),
            None,
        )
        .unwrap();
        let localhost = DstAddr::new("localhost", 443);
        // 若系统 hosts/resolver 返回 ::1，应严格选出 IPv6；若无 IPv6 hosts 也绝不能回退 127.0.0.1
        if let Ok(addr) = out_v6.resolve(&localhost).await {
            assert!(addr.is_ipv6(), "ip-version=ipv6 绝不能返回 IPv4: {addr}");
        }

        let out_v4 = WgOutbound::new_named_with_opts(
            "wg-v4-only",
            &cfg,
            resolver,
            Some(IpVersion::Ipv4),
            None,
        )
        .unwrap();
        let addr_v4 = out_v4.resolve(&localhost).await.expect("localhost ipv4");
        assert!(addr_v4.is_ipv4());
    }

    #[tokio::test]
    async fn dual_wireguard_tunnels_operate_independently() {
        init_log();
        let spawn_wg = || async {
            let (server_priv, _, _, server_pub_b64) = gen_keypair();
            let (_, client_pub, client_priv_b64, _) = gen_keypair();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server_port = udp.local_addr().unwrap().port();
            let index = WG_INDEX_SEQ.fetch_add(1, Ordering::Relaxed);
            let server_pub = PublicKey::from(&StaticSecret::from(server_priv));
            let rate_limiter = Arc::new(boringtun::noise::rate_limiter::RateLimiter::new(
                &server_pub,
                1024,
            ));
            let server_tunn = ServerTunn::new(
                StaticSecret::from(server_priv),
                PublicKey::from(client_pub),
                None,
                None,
                index,
                Some(rate_limiter),
            )
            .unwrap();
            tokio::spawn(wg_server_task(udp, server_tunn, Some(SERVER_TUN_IP), None));
            let cfg = WgCfg {
                server: "127.0.0.1".into(),
                port: server_port,
                private_key: client_priv_b64,
                public_key: server_pub_b64,
                pre_shared_key: None,
                persistent_keepalive: None,
                ip: Some(CLIENT_TUN_IP.to_string()),
                ipv6: None,
                udp: true,
                mtu: None,
            };
            (server_port, cfg)
        };

        let (p1, cfg1) = spawn_wg().await;
        let (p2, cfg2) = spawn_wg().await;
        assert_ne!(p1, p2);

        let wg1 = WgOutbound::new_named("wg-1", &cfg1, Arc::new(Resolver::system())).unwrap();
        let wg2 = WgOutbound::new_named("wg-2", &cfg2, Arc::new(Resolver::system())).unwrap();
        let dst = DstAddr::ip(SERVER_TUN_IP.into(), ECHO_PORT);

        let mut s1 = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            wg1.connect_stream(&Session::new_tcp("t".into(), None, dst.clone()), &dst),
        )
        .await
        .unwrap()
        .expect("wg1 建连应成功");
        let mut s2 = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            wg2.connect_stream(&Session::new_tcp("t".into(), None, dst.clone()), &dst),
        )
        .await
        .unwrap()
        .expect("wg2 建连应成功");

        s1.write_all(b"via-wg-1").await.unwrap();
        s2.write_all(b"via-wg-2").await.unwrap();
        let mut b1 = [0u8; 8];
        let mut b2 = [0u8; 8];
        tokio::time::timeout(std::time::Duration::from_secs(5), s1.read_exact(&mut b1))
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), s2.read_exact(&mut b2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b1, b"via-wg-1");
        assert_eq!(&b2, b"via-wg-2");
    }
}
