//! MASQUE (RFC 9484 CONNECT-IP / HTTP/3 Datagram) 出站协议实现。
//! 深度兼容 Cloudflare WARP MASQUE 模式与标准 MASQUE 网关。
//!
//! 链路架构：
//! 1. 握手层：QUIC (quinn) + ALPN ["h3"] + mTLS（基于 P-256 密钥对自签客户端证书，对端 SPKI 公钥钉选校验）；
//! 2. 协议层：HTTP/3 单向控制流协商 SETTINGS (CONNECT-IP + H3 Datagram) + 保持 QPACK 双流；
//!    首条双向流发起 Extended CONNECT (:protocol = "cf-connect-ip") 并宣告全网段路由 Capsule；
//! 3. 数据面：QUIC Datagram (Quarter Stream ID + Context ID 0) 承载原始 IP 数据报；
//!    桥接 smoltcp 用户态 TCP/UDP 协议栈（ip_stack）完成高并发点对点通信。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use p256::pkcs8::EncodePrivateKey;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use vp_common::{DstAddr, Error, Result};
use vp_config::MasqueCfg;
use vp_core::{Outbound, PacketConn, ProxyStream, Session};
use vp_dns::Resolver;

use crate::direct::DirectOutbound;
use crate::h3_min::{
    FRAME_DATA, FRAME_SETTINGS, STREAM_CONTROL, STREAM_QPACK_DECODER, STREAM_QPACK_ENCODER,
    decode_header_block, headers_frame, parse_frame,
};
use crate::ip_stack::{
    Cmd, IpStackPacketConn, IpStackTcpStream, SessionInner, SharedQueues, stack_task_with_mtu,
};

const DEFAULT_CONNECT_SNI: &str = "consumer-masque.cloudflareclient.com";
const DEFAULT_CONNECT_URI: &str = "https://cloudflareaccess.com";
const DEFAULT_MTU: u16 = 1280;

/// MASQUE 出站结构体
pub struct MasqueOutbound {
    name: Arc<str>,
    core: Arc<MasqueCore>,
    direct: Arc<DirectOutbound>,
    udp: bool,
    remote_dns_resolve: bool,
    dns_servers: Vec<SocketAddr>,
}

impl MasqueOutbound {
    pub fn new_named(name: &str, cfg: &MasqueCfg, resolver: Arc<Resolver>) -> Result<Self> {
        let _ = tokio::runtime::Handle::try_current()
            .map_err(|_| Error::Config("masque 出站必须在 tokio 运行时内构建".to_string()))?;

        let core = MasqueCore::init(cfg)?;
        let mut dns_servers: Vec<SocketAddr> = cfg
            .dns
            .iter()
            .filter_map(|s| {
                let s = s.trim();
                if let Ok(sa) = s.parse::<SocketAddr>() {
                    Some(sa)
                } else if let Ok(ip) = s.parse::<IpAddr>() {
                    Some(SocketAddr::new(ip, 53))
                } else {
                    None
                }
            })
            .collect();
        if dns_servers.is_empty() {
            dns_servers.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
        }
        Ok(Self {
            name: name.into(),
            core,
            direct: Arc::new(DirectOutbound::new(resolver, false)),
            udp: cfg.udp,
            remote_dns_resolve: cfg.remote_dns_resolve,
            dns_servers,
        })
    }

    async fn resolve_via_tunnel(&self, domain: &str, port: u16) -> Result<SocketAddr> {
        let server = self
            .dns_servers
            .iter()
            .find(|s| s.is_ipv4())
            .copied()
            .unwrap_or(self.dns_servers[0]);
        let dummy = DstAddr::ip(server.ip(), server.port());
        let sess = Session::new_udp("masque-dns".into(), None, dummy.clone());
        let mut pkt_conn = self.connect_packet(&sess, &dummy).await?;
        let tx_id: u16 = (vp_common::now_millis() as u16) ^ 0x5a3c;
        let query = vp_dns::wire::build_query(tx_id, domain, vp_dns::wire::QType::A);
        let local = SocketAddr::new(IpAddr::V4(self.core.local_v4), 0);
        // 隧道冷启动时可能仍在 QUIC 握手，短暂重发一次提高首包命中率
        for attempt in 0..2 {
            pkt_conn
                .send(&vp_core::UdpPacket {
                    src: local,
                    dst: server,
                    data: query.clone().into(),
                })
                .await?;
            let wait = if attempt == 0 {
                Duration::from_millis(1200)
            } else {
                Duration::from_millis(1800)
            };
            let res = tokio::time::timeout(wait, async {
                loop {
                    let resp = pkt_conn.recv().await?;
                    if let Some(msg) = vp_dns::wire::parse_response(&resp.data) {
                        if msg.id == tx_id {
                            let ips = vp_dns::wire::extract_ips(&msg, vp_dns::wire::TYPE_A);
                            if let Some((ip, _)) = ips.first() {
                                return Ok::<Option<SocketAddr>, Error>(Some(SocketAddr::new(
                                    *ip, port,
                                )));
                            }
                            return Ok(None);
                        }
                    }
                }
            })
            .await;
            if let Ok(Ok(Some(addr))) = res {
                return Ok(addr);
            }
        }
        Err(Error::Dns(format!("masque 隧道内 DNS 解析 {domain} 超时")))
    }

    async fn resolve(&self, dst: &DstAddr) -> Result<SocketAddr> {
        if let vp_common::Host::Domain(domain) = &dst.host {
            if self.remote_dns_resolve {
                match self.resolve_via_tunnel(domain, dst.port).await {
                    Ok(sa) => return Ok(sa),
                    Err(e) => {
                        debug!("masque 远端 DNS 解析 {domain} 失败，回落本地解析: {e}");
                    }
                }
            }
        }
        self.direct
            .resolve(dst)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::Addr(format!("masque 解析 {dst} 无结果")))
    }
}

#[async_trait::async_trait]
impl Outbound for MasqueOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    fn remote_addr(&self) -> Option<(String, u16)> {
        Some((self.core.server.clone(), self.core.port))
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    async fn connect_stream(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn ProxyStream>> {
        let saddr = self.resolve(dst).await?;
        debug!("masque connect_stream: {dst} -> {saddr}");
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<SessionInner>();
        self.core
            .cmd_tx
            .send(Cmd::Connect {
                dst: saddr,
                reply: reply_tx,
            })
            .await
            .map_err(|_| Error::Proto("masque 隧道任务已退出"))?;
        let (up_rx, down_tx) = reply_rx
            .await
            .map_err(|_| Error::Proto("masque 隧道任务已退出"))??;
        Ok(Box::new(IpStackTcpStream::new(up_rx, down_tx)))
    }

    async fn connect_packet(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn PacketConn>> {
        // 隧道内栈只能走 IP：域名目标在这里解析一次，绝不把 Fake-IP 塞进隧道
        let fixed = crate::udp_target::ip_only_session_target(dst).await?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<
            Result<(
                tokio::sync::mpsc::Receiver<crate::ip_stack::UpMsg>,
                tokio::sync::mpsc::Sender<crate::ip_stack::DownMsg>,
            )>,
        >();
        self.core
            .cmd_tx
            .send(Cmd::ConnectUdp { reply: reply_tx })
            .await
            .map_err(|_| Error::Proto("masque 隧道任务已退出"))?;
        let (up_rx, down_tx) = reply_rx
            .await
            .map_err(|_| Error::Proto("masque 隧道任务已退出"))??;
        let local_addr = SocketAddr::new(IpAddr::V4(self.core.local_v4), 0);
        Ok(Box::new(
            IpStackPacketConn::new(up_rx, down_tx, local_addr).with_fixed_dst(fixed),
        ))
    }
}

// ---------------------------------------------------------------------------
// 核心隧道管理器与后台事件循环
// ---------------------------------------------------------------------------

pub struct MasqueCore {
    cmd_tx: mpsc::Sender<Cmd>,
    local_v4: Ipv4Addr,
    #[allow(dead_code)]
    local_v6: Option<Ipv6Addr>,
    server: String,
    port: u16,
}

impl MasqueCore {
    pub fn init(cfg: &MasqueCfg) -> Result<Arc<Self>> {
        let local_v4: Ipv4Addr = cfg
            .ip
            .as_deref()
            .unwrap_or("172.16.0.2")
            .split('/')
            .next()
            .unwrap_or("172.16.0.2")
            .parse()
            .map_err(|e| Error::Config(format!("masque 非法 IPv4 地址: {e}")))?;

        let local_v6: Option<Ipv6Addr> = cfg
            .ipv6
            .as_deref()
            .and_then(|s| s.split('/').next().unwrap_or("").parse::<Ipv6Addr>().ok());

        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>(64);
        let core = Arc::new(Self {
            cmd_tx,
            local_v4,
            local_v6,
            server: cfg.server.clone(),
            port: cfg.port,
        });

        let queues = Arc::new(SharedQueues::new());
        let cfg_clone = cfg.clone();
        let queues_clone = queues.clone();
        let socket_opts = vp_transport::current_socket_opts();

        // 启动隧道网络维护任务与 smoltcp 栈任务（联动退出：MasqueCore 释放后自动终止重连循环）
        tokio::spawn(async move {
            let server = cfg_clone.server.clone();
            let port = cfg_clone.port;
            let stack_mtu = (cfg_clone.mtu.unwrap_or(DEFAULT_MTU) as usize).min(1200);
            let queues_wire = queues_clone.clone();

            tokio::select! {
                _ = tunnel_supervision_loop(cfg_clone, queues_wire, socket_opts) => {}
                _ = stack_task_with_mtu(cmd_rx, queues_clone, local_v4, local_v6, stack_mtu) => {}
            }
            info!("masque 隧道栈任务正常退出 [{server}:{port}]");
        });

        Ok(core)
    }
}

/// 隧道监管重连循环
async fn tunnel_supervision_loop(
    cfg: MasqueCfg,
    queues: Arc<SharedQueues>,
    socket_opts: Option<vp_transport::SocketOpts>,
) {
    let mut backoff = Duration::from_millis(500);
    loop {
        info!("masque 正在连接网关 [{}:{}]...", cfg.server, cfg.port);
        match connect_masque_tunnel(&cfg, socket_opts.as_ref()).await {
            Ok((conn, ep, hold_streams, quarter_stream_id)) => {
                info!("✓ masque 网关握手成功 [{}:{}]", cfg.server, cfg.port);
                backoff = Duration::from_millis(500);
                if let Err(e) =
                    run_tunnel_io(conn, ep, hold_streams, queues.clone(), quarter_stream_id).await
                {
                    warn!("masque 隧道 IO 异常中断: {e}");
                }
            }
            Err(e) => {
                warn!("masque 网关连接失败: {e}，将在 {:?} 后重试", backoff);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(15));
            }
        }
    }
}

/// 执行数据报双向转发（QUIC Datagram ↔ smoltcp 队列）
async fn run_tunnel_io(
    conn: quinn::Connection,
    _ep: quinn::Endpoint,
    mut hold_streams: H3HoldStreams,
    queues: Arc<SharedQueues>,
    quarter_stream_id: u64,
) -> Result<()> {
    let mut drain_buf = vec![0u8; 4096];
    // 隧道建连前用户态栈可能已排入 SYN，建连就绪后立刻排空一次
    flush_tx_queue(&conn, &queues, quarter_stream_id);

    loop {
        tokio::select! {
            // 接收上行 QUIC Datagram
            res = conn.read_datagram() => {
                let data = match res {
                    Ok(d) => d,
                    Err(e) => return Err(Error::Io(std::io::Error::other(format!("quic read_datagram: {e}")))),
                };
                if let Some(ip_packet) = parse_masque_datagram(&data, quarter_stream_id) {
                    queues.rx.lock().unwrap().push_back(ip_packet);
                }
            }
            // 响应流排空与保活（对端关闭流或发送后续 Capsule）
            read_res = hold_streams.connect_recv.read(&mut drain_buf) => {
                match read_res {
                    Ok(Some(0)) | Ok(None) => {
                        return Err(Error::Proto("masque CONNECT 流被对端关闭"));
                    }
                    Ok(Some(n)) => {
                        debug!("masque 收到双向流后续数据 {n}B: {:02x?}", &drain_buf[..n.min(64)]);
                    }
                    Err(e) => {
                        return Err(Error::ProtoMsg(format!("masque CONNECT 流读取失败: {e}")));
                    }
                }
            }
            // 发送下行待注入隧道的 IP 报文（事件驱动通知）
            _ = queues.notify_tx.notified() => {
                flush_tx_queue(&conn, &queues, quarter_stream_id);
            }
            // 兜底微定时器（防极端竞态）
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                flush_tx_queue(&conn, &queues, quarter_stream_id);
            }
        }
    }
}

fn flush_tx_queue(conn: &quinn::Connection, queues: &SharedQueues, quarter_stream_id: u64) {
    let packets: Vec<Vec<u8>> = {
        let mut tx = queues.tx.lock().unwrap();
        let mut list = Vec::with_capacity(tx.len().min(64));
        while let Some(pkt) = tx.pop_front() {
            list.push(pkt);
            if list.len() >= 64 {
                break;
            }
        }
        list
    };

    for pkt in packets {
        let dgram = encode_masque_datagram(quarter_stream_id, &pkt);
        if let Err(e) = conn.send_datagram(dgram.into()) {
            debug!("masque send_datagram 失败或丢弃: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// 数据报编解码 (RFC 9297 & RFC 9484)
// ---------------------------------------------------------------------------

/// 解析 MASQUE 数据报：[Quarter Stream ID varint][Context ID varint][IP Packet...]
fn parse_masque_datagram(data: &[u8], expected_quarter_stream_id: u64) -> Option<Vec<u8>> {
    let (qid, n1) = parse_quic_varint(data)?;
    if qid != expected_quarter_stream_id {
        return None;
    }
    let (context_id, n2) = parse_quic_varint(&data[n1..])?;
    if context_id != 0 {
        // 非 IP 数据报上下文，予以丢弃
        return None;
    }
    let payload = &data[n1 + n2..];
    if payload.is_empty() {
        return None;
    }
    Some(payload.to_vec())
}

/// 编码 MASQUE 数据报：[Quarter Stream ID varint][Context ID = 0 varint][IP Packet]
fn encode_masque_datagram(quarter_stream_id: u64, packet: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + packet.len());
    write_quic_varint(&mut buf, quarter_stream_id);
    write_quic_varint(&mut buf, 0); // Context ID = 0 (IP payload)
    buf.extend_from_slice(packet);
    buf
}

fn parse_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    if buf.is_empty() {
        return None;
    }
    let first = buf[0];
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

fn write_quic_varint(buf: &mut Vec<u8>, val: u64) {
    if val < (1 << 6) {
        buf.push(val as u8);
    } else if val < (1 << 14) {
        buf.push(0x40 | ((val >> 8) as u8));
        buf.push(val as u8);
    } else if val < (1 << 30) {
        buf.push(0x80 | ((val >> 24) as u8));
        buf.push((val >> 16) as u8);
        buf.push((val >> 8) as u8);
        buf.push(val as u8);
    } else {
        buf.push(0xc0 | ((val >> 56) as u8));
        buf.push((val >> 48) as u8);
        buf.push((val >> 40) as u8);
        buf.push((val >> 32) as u8);
        buf.push((val >> 24) as u8);
        buf.push((val >> 16) as u8);
        buf.push((val >> 8) as u8);
        buf.push(val as u8);
    }
}

// ---------------------------------------------------------------------------
// QUIC / TLS / HTTP/3 连接建立
// ---------------------------------------------------------------------------

struct H3HoldStreams {
    #[allow(dead_code)]
    ctl: quinn::SendStream,
    #[allow(dead_code)]
    qpack_enc: quinn::SendStream,
    #[allow(dead_code)]
    qpack_dec: quinn::SendStream,
    #[allow(dead_code)]
    connect_send: quinn::SendStream,
    #[allow(dead_code)]
    connect_recv: quinn::RecvStream,
}

async fn connect_masque_tunnel(
    cfg: &MasqueCfg,
    socket_opts: Option<&vp_transport::SocketOpts>,
) -> Result<(quinn::Connection, quinn::Endpoint, H3HoldStreams, u64)> {
    let sni = cfg.sni.as_deref().unwrap_or(DEFAULT_CONNECT_SNI);
    let connect_uri = cfg.uri.as_deref().unwrap_or(DEFAULT_CONNECT_URI);

    // 1. 生成并加载客户端 mTLS 证书配置
    let quinn_client_cfg = build_quinn_client_config(cfg, sni)?;

    // 支持域名解析（含内置节点 DNS 与 ip-version）与 IP 直接解析 (如 engage.cloudflareclient.com)
    let target = vp_transport::resolve_node_addrs_with_opts(&cfg.server, cfg.port, socket_opts)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| {
            Error::Config(format!(
                "未能解析域名 [{}:{}] 的 IP 地址",
                cfg.server, cfg.port
            ))
        })?;

    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let tokio_sock = match socket_opts.cloned() {
        Some(opts) => vp_transport::CURRENT_SOCKET_OPTS
            .scope(Some(opts), async {
                vp_transport::create_udp_socket(bind_addr)
            })
            .await
            .map_err(|e| {
                Error::Io(std::io::Error::other(format!(
                    "创建 masque UDP 套接字失败: {e}"
                )))
            })?,
        None => vp_transport::create_udp_socket(bind_addr).map_err(|e| {
            Error::Io(std::io::Error::other(format!(
                "创建 masque UDP 套接字失败: {e}"
            )))
        })?,
    };
    let std_sock = tokio_sock.into_std().map_err(Error::Io)?;
    let mut ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        std_sock,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| {
        Error::Io(std::io::Error::other(format!(
            "创建 quinn 客户端端点失败: {e}"
        )))
    })?;
    ep.set_default_client_config(quinn_client_cfg);

    let conn = ep
        .connect(target, sni)
        .map_err(|e| Error::ProtoMsg(format!("quic 发起连接失败: {e}")))?
        .await
        .map_err(|e| Error::ProtoMsg(format!("quic 握手失败: {e}")))?;

    // 启动服务器单向流（CONTROL / QPACK）排空，避免关键流阻塞或触发 H3_CLOSED_CRITICAL_STREAM
    crate::h3_min::spawn_uni_drainer(conn.clone());

    // 2. 发起 HTTP/3 控制流与 QPACK 流
    // 控制流: STREAM_CONTROL (0x00) + SETTINGS (0x04) 包含扩展 CONNECT 协议与 Datagram 协商
    let mut ctl = conn.open_uni().await.map_err(quic_err)?;
    let mut ctl_buf = Vec::new();
    write_quic_varint(&mut ctl_buf, STREAM_CONTROL);
    write_quic_varint(&mut ctl_buf, FRAME_SETTINGS);
    // SETTINGS payload:
    // 0x08 (SETTINGS_ENABLE_CONNECT_PROTOCOL) = 1
    // 0x33 (SETTINGS_H3_DATAGRAM) = 1
    // 0x0276 (SETTINGS_H3_DATAGRAM_00) = 1
    let mut settings_payload = Vec::new();
    write_quic_varint(&mut settings_payload, 0x08);
    write_quic_varint(&mut settings_payload, 1);
    write_quic_varint(&mut settings_payload, 0x33);
    write_quic_varint(&mut settings_payload, 1);
    write_quic_varint(&mut settings_payload, 0x276);
    write_quic_varint(&mut settings_payload, 1);

    write_quic_varint(&mut ctl_buf, settings_payload.len() as u64);
    ctl_buf.extend_from_slice(&settings_payload);
    ctl.write_all(&ctl_buf).await.map_err(quic_err)?;

    // QPACK 单向流声明
    let mut qpack_enc = conn.open_uni().await.map_err(quic_err)?;
    let mut enc_buf = Vec::new();
    write_quic_varint(&mut enc_buf, STREAM_QPACK_ENCODER);
    qpack_enc.write_all(&enc_buf).await.map_err(quic_err)?;

    let mut qpack_dec = conn.open_uni().await.map_err(quic_err)?;
    let mut dec_buf = Vec::new();
    write_quic_varint(&mut dec_buf, STREAM_QPACK_DECODER);
    qpack_dec.write_all(&dec_buf).await.map_err(quic_err)?;

    // 3. 打开双向流 (Stream 0) 发送 Extended CONNECT 请求
    let (mut req_send, mut req_recv) = conn.open_bi().await.map_err(quic_err)?;
    let stream_id = req_send.id().index();
    let quarter_stream_id = stream_id / 4;

    // 解析 URI 权威域名与路径
    let (authority, path) = parse_uri_parts(connect_uri);

    let headers = vec![
        (":method", "CONNECT"),
        (":protocol", "cf-connect-ip"),
        (":scheme", "https"),
        (":authority", &authority),
        (":path", &path),
        ("capsule-protocol", "?1"),
        ("user-agent", ""),
    ];

    let h_frame = headers_frame(&headers);
    req_send.write_all(&h_frame).await.map_err(quic_err)?;

    // 4. 等待对端返回响应 HEADERS 帧（增量读取并跳过 HTTP/3 GREASE/未知帧）并校验状态码
    let mut resp_acc = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let decoded_headers = 'read_headers: loop {
        while let Some((frame_ty, payload, consumed)) = parse_frame(&resp_acc) {
            resp_acc.drain(..consumed);
            if frame_ty == crate::h3_min::FRAME_HEADERS {
                break 'read_headers decode_header_block(&payload)?;
            }
            if frame_ty == crate::h3_min::FRAME_DATA {
                return Err(Error::Proto("masque 预期 HEADERS 帧，却收到 DATA 帧"));
            }
            // RFC 9114 §7.2.8: 忽略 HTTP/3 GREASE (0x1f*N + 0x21) 及未知帧类型，继续读后续帧
            debug!(
                "masque 跳过 HTTP/3 非 HEADERS 帧 (type=0x{frame_ty:x}, len={})",
                payload.len()
            );
        }
        let n = req_recv
            .read(&mut chunk)
            .await
            .map_err(quic_err)?
            .ok_or(Error::Proto("masque 握手时对端过早关闭流"))?;
        resp_acc.extend_from_slice(&chunk[..n]);
        if resp_acc.len() > 64 * 1024 {
            return Err(Error::Proto("masque HTTP/3 响应帧过大"));
        }
    };
    let status_str = decoded_headers
        .iter()
        .find(|(k, _)| k == ":status")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let status: u16 = status_str.parse().unwrap_or(0);
    if !(200..=299).contains(&status) {
        return Err(Error::ProtoMsg(format!(
            "masque CONNECT-IP 拒绝连接，HTTP 状态码: {status_str}"
        )));
    }

    // 5. 发送全网段路由宣告 Capsule (Type 3)
    debug!("masque CONNECT-IP 响应 headers: {decoded_headers:?}, qid={quarter_stream_id}");
    let route_capsule = build_route_advertisement_capsule();
    let mut data_frame = Vec::new();
    write_quic_varint(&mut data_frame, FRAME_DATA);
    write_quic_varint(&mut data_frame, route_capsule.len() as u64);
    data_frame.extend_from_slice(&route_capsule);
    req_send.write_all(&data_frame).await.map_err(quic_err)?;

    Ok((
        conn,
        ep,
        H3HoldStreams {
            ctl,
            qpack_enc,
            qpack_dec,
            connect_send: req_send,
            connect_recv: req_recv,
        },
        quarter_stream_id,
    ))
}

fn parse_uri_parts(uri: &str) -> (String, String) {
    if let Some(rest) = uri.strip_prefix("https://") {
        if let Some((host, path)) = rest.split_once('/') {
            (host.to_string(), format!("/{path}"))
        } else {
            (rest.to_string(), "/".to_string())
        }
    } else {
        (uri.to_string(), "/".to_string())
    }
}

/// 构造全网段 ROUTE_ADVERTISEMENT Capsule (RFC 9484 Type 3)
fn build_route_advertisement_capsule() -> Vec<u8> {
    // 路由项 1: IPv4 0.0.0.0 - 255.255.255.255, protocol 0 (10 字节)
    // 路由项 2: IPv6 :: - ffff:...:ffff, protocol 0 (34 字节)
    // Total len = 44 字节 (0x2c)
    let mut payload = Vec::with_capacity(44);
    // Route 1
    payload.push(4); // IPv4
    payload.extend_from_slice(&[0, 0, 0, 0]);
    payload.extend_from_slice(&[255, 255, 255, 255]);
    payload.push(0); // Protocol 0 (all)

    // Route 2
    payload.push(6); // IPv6
    payload.extend_from_slice(&[0u8; 16]);
    payload.extend_from_slice(&[0xffu8; 16]);
    payload.push(0); // Protocol 0 (all)

    let mut capsule = Vec::with_capacity(2 + payload.len());
    write_quic_varint(&mut capsule, 3); // capsuleTypeRouteAdvertisement = 3
    write_quic_varint(&mut capsule, payload.len() as u64);
    capsule.extend_from_slice(&payload);
    capsule
}

// ---------------------------------------------------------------------------
// TLS 客户端认证与公钥钉选校验
// ---------------------------------------------------------------------------

fn strip_pem_base64(input: &str) -> String {
    input
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("-----BEGIN ") && !l.starts_with("-----END "))
        .collect::<Vec<_>>()
        .join("")
}

fn build_quinn_client_config(cfg: &MasqueCfg, _sni: &str) -> Result<quinn::ClientConfig> {
    let priv_b64 = strip_pem_base64(cfg.private_key.trim());
    let priv_der = base64::engine::general_purpose::STANDARD
        .decode(priv_b64)
        .map_err(|e| Error::Config(format!("masque private-key base64 格式无效: {e}")))?;

    // 转换 SEC1 到 PKCS#8（如果输入是 SEC1 ECPrivateKey）
    let pkcs8_bytes = if let Ok(secret) = p256::SecretKey::from_sec1_der(&priv_der) {
        secret
            .to_pkcs8_der()
            .map_err(|e| Error::Config(format!("SEC1 转 PKCS8 失败: {e}")))?
            .as_bytes()
            .to_vec()
    } else {
        priv_der.clone()
    };

    // 基于 rcgen 生成自签名客户端证书
    let key_pair = rcgen::KeyPair::try_from(pkcs8_bytes.as_slice())
        .map_err(|e| Error::Config(format!("rcgen 解析 P-256 私钥失败: {e}")))?;
    let cert_params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| Error::Config(format!("生成证书参数失败: {e}")))?;
    let cert = cert_params
        .self_signed(&key_pair)
        .map_err(|e| Error::Config(format!("生成自签名证书失败: {e}")))?;
    let cert_der = cert.der().to_vec();

    let client_cert = vec![rustls::pki_types::CertificateDer::from(cert_der)];
    let client_key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(pkcs8_bytes),
    );

    let pinned_pub = match cfg.public_key.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let clean = strip_pem_base64(raw.trim());
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(clean)
                .map_err(|e| Error::Config(format!("masque public-key base64 格式无效: {e}")))?;
            Some(decoded)
        }
        _ => None,
    };

    let verifier = build_server_verifier(cfg.skip_cert_verify, pinned_pub)?;

    let mut crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(client_cert, client_key)
        .map_err(|e| Error::Config(format!("配置 mTLS 客户端认证失败: {e}")))?;
    crypto.alpn_protocols = vec![b"h3".to_vec()];

    let mut quinn_cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
            .map_err(|e| Error::Config(format!("构建 quic 客户端配置失败: {e}")))?,
    ));

    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    let mtu = cfg.mtu.unwrap_or(DEFAULT_MTU) as u32;
    let _ = mtu;
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    quinn_cfg.transport_config(Arc::new(transport));

    Ok(quinn_cfg)
}

#[derive(Debug)]
struct MasqueCertVerifier {
    /// 标准 webpki 校验器（证书链 + 主机名）；仅当显式 skip_cert_verify 或配置了 public-key 钉选时为 None
    inner: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    pinned_pubkey: Option<Vec<u8>>,
    supported_algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

/// 构造 MASQUE 服务器证书校验器。
/// - 显式配置了 `public-key`（SPKI 公钥钉选）：直接以钉选公钥 + TLS 握手签名验证服务端身份，
///   兼容 Cloudflare WARP MASQUE 等自签证书 + 伪装 SNI（如 www.speedtest.net）场景；
/// - 显式 `skip_cert_verify: true`：跳过标准链校验；
/// - 否则（既无钉选公钥也未跳过）：强制走标准 WebPKI 校验（证书链 + 主机名），杜绝无条件放行。
fn build_server_verifier(
    skip_verify: bool,
    pinned_pubkey: Option<Vec<u8>>,
) -> Result<MasqueCertVerifier> {
    let supported_algs = rustls::crypto::ring::default_provider().signature_verification_algorithms;
    let inner: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>> =
        if skip_verify || pinned_pubkey.is_some() {
            None
        } else {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Some(
                rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
                    .build()
                    .map_err(|e| Error::Config(format!("构建 webpki 证书校验器失败: {e}")))?,
            )
        };
    Ok(MasqueCertVerifier {
        inner,
        pinned_pubkey,
        supported_algs,
    })
}

impl rustls::client::danger::ServerCertVerifier for MasqueCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // 仅当既未配置钉选公钥也未 skip_cert_verify 时，走标准 WebPKI 链+主机名校验
        if let Some(inner) = &self.inner {
            inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }

        // 叠加钉选对端公钥校验（配置了 public-key 时）
        if let Some(ref expected) = self.pinned_pubkey {
            let cert_bytes = end_entity.as_ref();
            // 检查证书中是否包含钉选公钥（或 SPKI 的未压缩点字节 65 字节）
            let matched = if expected.len() >= 65 {
                let tail = &expected[expected.len() - 65..];
                cert_bytes.windows(65).any(|w| w == tail)
            } else {
                cert_bytes
                    .windows(expected.len())
                    .any(|w| w == expected.as_slice())
            };

            if !matched {
                warn!("masque 证书公钥与节点配置中 public-key 不匹配");
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ));
            }
        }

        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        match &self.inner {
            Some(v) => v.verify_tls12_signature(message, cert, dss),
            None if self.pinned_pubkey.is_some() => {
                rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
            }
            None => Ok(rustls::client::danger::HandshakeSignatureValid::assertion()),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        match &self.inner {
            Some(v) => v.verify_tls13_signature(message, cert, dss),
            None if self.pinned_pubkey.is_some() => {
                rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
            }
            None => Ok(rustls::client::danger::HandshakeSignatureValid::assertion()),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        match &self.inner {
            Some(v) => v.supported_verify_schemes(),
            None => self.supported_algs.supported_schemes(),
        }
    }
}

fn quic_err(e: impl std::fmt::Debug) -> Error {
    Error::Io(std::io::Error::other(format!("quic io: {e:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quic_varint_roundtrip() {
        let test_values = [
            0,
            1,
            63,
            64,
            16383,
            16384,
            1073741823,
            1073741824,
            0x0276,
            u64::MAX >> 2,
        ];
        for val in test_values {
            let mut buf = Vec::new();
            write_quic_varint(&mut buf, val);
            let (decoded, len) = parse_quic_varint(&buf).expect("decode varint");
            assert_eq!(decoded, val);
            assert_eq!(len, buf.len());
        }
    }

    #[test]
    fn test_masque_datagram_roundtrip() {
        let packet = b"hello masque ip packet";
        let quarter_stream_id = 0;
        let dgram = encode_masque_datagram(quarter_stream_id, packet);
        let parsed = parse_masque_datagram(&dgram, quarter_stream_id).expect("parse datagram");
        assert_eq!(parsed, packet);

        // 验证若 quarter_stream_id 不匹配则被丢弃
        assert!(parse_masque_datagram(&dgram, 1).is_none());
    }

    #[test]
    fn test_route_advertisement_capsule() {
        let capsule = build_route_advertisement_capsule();
        assert!(!capsule.is_empty());
        let (capsule_type, n1) = parse_quic_varint(&capsule).expect("capsule type");
        assert_eq!(capsule_type, 3);
        let (payload_len, n2) = parse_quic_varint(&capsule[n1..]).expect("capsule len");
        assert_eq!(capsule.len(), n1 + n2 + payload_len as usize);
        assert_eq!(payload_len, 44);
    }

    #[test]
    fn test_uri_parts_parsing() {
        assert_eq!(
            parse_uri_parts("https://cloudflareaccess.com"),
            ("cloudflareaccess.com".to_string(), "/".to_string())
        );
        assert_eq!(
            parse_uri_parts("https://gateway.example.com:8443/masque"),
            (
                "gateway.example.com:8443".to_string(),
                "/masque".to_string()
            )
        );
    }

    #[test]
    fn test_client_config_generation() {
        let priv_b64 = "MHcCAQEEIBsdMrQ/Ai+aaQdjsexdBeTAbcZOKQthvFEy+urepiGzoAoGCCqGSM49AwEHoUQDQgAE7dGjdy1OZlfH9yaBWRHGG9Esle5yXI43Bia9X+5pSNKsLaRk9qg5AB8a3kgkwTv/+rSJWg+EcrJW79BqyGLlIQ==";
        let pub_b64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==";
        let cfg = MasqueCfg {
            server: "162.159.199.2".to_string(),
            port: 443,
            private_key: priv_b64.to_string(),
            public_key: Some(pub_b64.to_string()),
            ip: Some("172.16.0.2".to_string()),
            ipv6: Some("2606:4700:110::1".to_string()),
            uri: None,
            sni: None,
            mtu: Some(1280),
            udp: true,
            remote_dns_resolve: true,
            dns: vec![],
            skip_cert_verify: false,
            network: None,
        };

        let client_cfg = build_quinn_client_config(&cfg, "consumer-masque.cloudflareclient.com");
        assert!(client_cfg.is_ok(), "应当成功解析私钥并生成自签名证书");
    }

    use rustls::client::danger::ServerCertVerifier;

    fn self_signed_cert() -> rustls::pki_types::CertificateDer<'static> {
        let ck = rcgen::generate_simple_self_signed(vec!["self-signed.example.com".to_string()])
            .expect("生成自签名证书失败");
        rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec())
    }

    fn dns_name(name: &str) -> rustls::pki_types::ServerName<'static> {
        rustls::pki_types::ServerName::try_from(name.to_string()).expect("ServerName 非法")
    }

    #[test]
    fn test_masque_verifier_default_rejects_untrusted() {
        // 回归：缺省（未配 skip_cert_verify）必须走标准 webpki 校验——
        // 此前自定义校验器兜底直接 Ok(assertion())，自签名证书无条件放行
        let v = build_server_verifier(false, None).unwrap();
        let cert = self_signed_cert();
        let res = v.verify_server_cert(
            &cert,
            &[],
            &dns_name("self-signed.example.com"),
            &[],
            rustls::pki_types::UnixTime::now(),
        );
        assert!(res.is_err(), "缺省校验器必须拒绝不受信任的证书");
    }

    #[test]
    fn test_masque_verifier_explicit_skip_accepts() {
        // 显式 skip_cert_verify: true 才无条件信任
        let v = build_server_verifier(true, None).unwrap();
        let cert = self_signed_cert();
        let res = v.verify_server_cert(
            &cert,
            &[],
            &dns_name("self-signed.example.com"),
            &[],
            rustls::pki_types::UnixTime::now(),
        );
        assert!(res.is_ok(), "显式 skip_cert_verify 应放行");
    }

    #[test]
    fn test_masque_verifier_pin_mismatch_rejects() {
        // 自签名场景（skip=true）+ 钉选公钥不匹配：仍必须拒绝
        let v = build_server_verifier(true, Some(vec![0u8; 65])).unwrap();
        let cert = self_signed_cert();
        let res = v.verify_server_cert(
            &cert,
            &[],
            &dns_name("self-signed.example.com"),
            &[],
            rustls::pki_types::UnixTime::now(),
        );
        assert!(res.is_err(), "钉选公钥不匹配必须拒绝");
    }

    #[test]
    fn test_masque_verifier_pin_match_accepts_without_skip_verify() {
        // 典型 masque-converter 导出：skip_cert_verify=false + public-key 钉选 + 伪装 SNI
        let ck =
            rcgen::generate_simple_self_signed(vec!["consumer-masque.cloudflareclient.com".into()])
                .expect("生成自签名证书失败");
        let spki_der = ck.key_pair.public_key_der();
        let cert = rustls::pki_types::CertificateDer::from(ck.cert.der().to_vec());
        let v = build_server_verifier(false, Some(spki_der)).unwrap();
        let res = v.verify_server_cert(
            &cert,
            &[],
            &dns_name("www.speedtest.net"),
            &[],
            rustls::pki_types::UnixTime::now(),
        );
        assert!(
            res.is_ok(),
            "钉选公钥匹配时应放行自签证书与伪装 SNI: {res:?}"
        );
    }
}
