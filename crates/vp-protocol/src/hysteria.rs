//! Hysteria v1 协议（QUIC + struc 大端二进制帧 + XPlus / wechat-video 混淆）。
//!
//! 线上格式对齐 apernet/hysteria `hy1` 分支 `core/cs/protocol.go`
//! （lunixbochs/struc 默认大端序）：
//! - 控制流：`[u8 版本=3]` + clientHello `{u64 SendBPS, u64 RecvBPS, u16 AuthLen, Auth}`
//!   ← serverHello `{u8 OK, u64 SendBPS, u64 RecvBPS, u16 MsgLen, Msg}`
//! - TCP：每连接一条双向流，clientRequest `{u8 UDP=0, u16 HostLen, Host, u16 Port}`
//!   ← serverResponse `{u8 OK, u32 UDPSessionID, u16 MsgLen, Msg}`，随后为原始字节流
//! - UDP：clientRequest `{UDP=1, 空 Host, Port=0}` ← serverResponse `{OK, UDPSessionID}`，
//!   数据报走 QUIC datagram：udpMessage `{u32 Session, u16 HostLen, Host, u16 Port,
//!   u16 MsgID, u8 FragID, u8 FragCount, u16 DataLen, Data}`
//! - XPlus 混淆（obfs，值为密码本身）：报文 = `[16B 随机盐][SHA256(key‖salt) 循环 XOR 载荷]`
//! - `protocol: wechat-video` 伪装：发送报文前置 13 字节微信视频包头（若同时配置
//!   obfs，则包头位于 XPlus 混淆外层：`[13B WeChat][XPlus(QUIC)]`）。`faketcp` 暂不支持。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::task::{Poll, ready};

use async_trait::async_trait;
use sha2::{Digest as ShaDigest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, mpsc};

use vp_common::{DstAddr, Error, Result};
use vp_core::inbound::InboundCtx;
use vp_core::session::Session;
use vp_core::tunnel::{RelayHook, relay};
use vp_core::{Inbound, Outbound, PacketConn, ProxyStream, UdpPacket};

const PROTOCOL_VERSION: u8 = 3;
/// 微信视频 UDP 伪装 13 字节固定模板（[2..6] 为大端自增序号）
const WECHAT_HEAD_PREFIX: [u8; 2] = [0xa1, 0x08];
const WECHAT_HEAD_SUFFIX: [u8; 7] = [0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30];
const WECHAT_HEADER_LEN: usize = 13;

// ---------------------------------------------------------------------------
// XPlus 混淆（hysteria v1 obfs；报文格式：[16B salt][XOR 载荷]）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct XPlusObfs {
    key: Vec<u8>,
}

impl XPlusObfs {
    pub fn new(password: &[u8]) -> Self {
        XPlusObfs {
            key: password.to_vec(),
        }
    }

    fn keystream(&self, salt: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(&self.key);
        hasher.update(salt);
        let mut ks = [0u8; 32];
        ks.copy_from_slice(&hasher.finalize());
        ks
    }

    pub fn obfuscate(&self, plain: &[u8], salt: &[u8; 16]) -> Vec<u8> {
        let ks = self.keystream(salt);
        let mut out = Vec::with_capacity(16 + plain.len());
        out.extend_from_slice(salt);
        for (i, c) in plain.iter().enumerate() {
            out.push(c ^ ks[i % 32]);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 出站
// ---------------------------------------------------------------------------

/// quinn WriteError → vp Error
fn we(e: quinn::WriteError) -> Error {
    Error::Io(std::io::Error::other(format!("hy1 写流: {e}")))
}

/// quinn ReadExactError → vp Error
fn re(e: quinn::ReadExactError) -> Error {
    Error::Io(std::io::Error::other(format!("hy1 读流: {e}")))
}

pub struct Hysteria1Outbound {
    name: String,
    server: String,
    port: u16,
    port_ranges: Vec<(u16, u16)>,
    hop_interval_secs: u64,
    auth: Vec<u8>,
    sni: String,
    alpn: Vec<String>,
    skip_verify: bool,
    send_bps: u64,
    recv_bps: u64,
    obfs: Option<Arc<XPlusObfs>>,
    wechat_video: bool,
    session: Mutex<Option<Arc<Hy1Session>>>,
}

pub struct Hy1Session {
    pub conn: quinn::Connection,
    pub endpoint: quinn::Endpoint,
    pub udp_demux: Arc<Hy1UdpDemuxer>,
    /// 控制流句柄：与连接同生命周期持有，避免 Drop 触发 RESET/STOP 影响会话
    pub _ctl_streams: (quinn::SendStream, quinn::RecvStream),
    pub created_at: std::time::Instant,
}

impl Hy1Session {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

impl Hysteria1Outbound {
    pub fn new(cfg: &vp_config::Hysteria1Cfg) -> Result<Self> {
        let proto = cfg
            .protocol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("udp");
        let wechat_video = match proto.to_ascii_lowercase().as_str() {
            "udp" => false,
            "wechat-video" | "wechat_video" => true,
            _ => {
                return Err(Error::Unsupported(format!(
                    "hysteria v1 protocol {proto:?} 暂不支持（仅支持 udp / wechat-video）"
                )));
            }
        };
        // v1 的 obfs 字段即为混淆密码（mihomo 语义）；兼容 obfs-password
        let obfs_pass = cfg
            .obfs_password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                cfg.obfs
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            });
        let obfs = obfs_pass.map(|p| Arc::new(XPlusObfs::new(p.as_bytes())));
        // auth 语义（对齐 Clash Premium / mihomo 两种写法）：
        // - mihomo：auth = 密码；auth-str = 编码方法（str/base64）
        // - Clash Premium：auth-str 就是密码本身
        let method = cfg.auth_str.as_deref().unwrap_or("").trim();
        let auth: Vec<u8> = match cfg.auth.as_deref().filter(|s| !s.is_empty()) {
            Some(a) if method.eq_ignore_ascii_case("base64") => {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(a.trim())
                    .map_err(|e| Error::Config(format!("hysteria v1 auth base64 解码失败: {e}")))?
            }
            Some(a) => a.as_bytes().to_vec(),
            None if !method.is_empty()
                && !method.eq_ignore_ascii_case("str")
                && !method.eq_ignore_ascii_case("base64") =>
            {
                // Clash Premium 兼容：auth-str 即密码
                method.as_bytes().to_vec()
            }
            None => return Err(Error::Config("hysteria v1 缺少 auth / auth-str".into())),
        };
        let port_ranges = cfg
            .ports
            .as_deref()
            .map(crate::hysteria2::parse_port_ranges)
            .unwrap_or_default();
        let hop_interval_secs = cfg.hop_interval.unwrap_or(30).max(5);
        // hy1 服务端严格拒绝 SendBPS==0 或 RecvBPS==0（"invalid rate from client"），
        // 缺省或填 0 时兜底到合理默认值，防止节点未写 up/down 时无法握手。
        let up_mbps = cfg.up.unwrap_or(100).max(1) as u64;
        let down_mbps = cfg.down.unwrap_or(500).max(1) as u64;
        let sni = cfg
            .sni
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cfg.server)
            .to_string();
        Ok(Hysteria1Outbound {
            name: "hysteria".into(),
            server: cfg.server.clone(),
            port: cfg.port,
            port_ranges,
            hop_interval_secs,
            auth,
            sni,
            alpn: {
                let mut list: Vec<String> = cfg
                    .alpn
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                // 兜底追加 hysteria（服务器只认 hysteria 而配置写了 h3 的场景）
                if !list.iter().any(|a| a.eq_ignore_ascii_case("hysteria")) {
                    list.push("hysteria".into());
                }
                list
            },
            skip_verify: cfg.skip_cert_verify,
            send_bps: up_mbps * 125_000,
            recv_bps: down_mbps * 125_000,
            obfs,
            wechat_video,
            session: Mutex::new(None),
        })
    }

    fn client_config(&self) -> quinn::ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut crypto = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        if self.skip_verify {
            crypto
                .dangerous()
                .set_certificate_verifier(Arc::new(Hy1NoVerify));
        }
        crypto.alpn_protocols = self
            .alpn
            .iter()
            .map(|a| a.as_bytes().to_vec())
            .collect::<Vec<_>>();
        let mut cfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(crypto).expect("hy1 client cfg"),
        ));
        let mut t = quinn::TransportConfig::default();
        t.datagram_receive_buffer_size(Some(1 << 20));
        t.max_idle_timeout(Some(
            std::time::Duration::from_secs(30)
                .try_into()
                .expect("idle timeout"),
        ));
        t.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
        cfg.transport_config(Arc::new(t));
        cfg
    }

    async fn connect_quic(&self) -> Result<(quinn::Connection, quinn::Endpoint)> {
        let port = crate::hysteria2::pick_port_from_ranges(self.port, &self.port_ranges);
        let addrs = vp_transport::resolve_node_addrs(&self.server, port).await?;
        vp_transport::race_addrs(&addrs, vp_transport::HAPPY_EYEBALLS_DELAY, |addr| {
            self.connect_quic_addr(addr)
        })
        .await
    }

    async fn connect_quic_addr(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<(quinn::Connection, quinn::Endpoint)> {
        tracing::debug!(
            target: "hy1",
            %addr,
            sni = %self.sni,
            alpn = ?self.alpn,
            wechat_video = self.wechat_video,
            "hy1: 开始 QUIC 握手"
        );
        let bind: &'static str = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let sock = vp_transport::create_udp_socket(bind.parse().unwrap())?;
        let mut ep = if self.obfs.is_some() || self.wechat_video {
            let wrapped = Arc::new(Hy1UdpSocket::new(
                sock,
                self.obfs.clone(),
                self.wechat_video,
            ));
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                wrapped,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 endpoint: {e}"))))?
        } else {
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                sock.into_std().map_err(Error::Io)?,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 endpoint: {e}"))))?
        };
        ep.set_default_client_config(self.client_config());
        let conn = ep
            .connect(addr, self.sni.as_str())
            .map_err(|e| Error::Addr(format!("hy1 连接参数: {e}")))?
            .await
            .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 QUIC 握手: {e}"))))?;
        tracing::debug!(target: "hy1", "hy1: QUIC 握手完成");
        Ok((conn, ep))
    }

    /// 控制流认证（版本字节 + clientHello ← serverHello），返回控制流句柄
    async fn auth(
        &self,
        conn: &quinn::Connection,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        let fut = self.auth_inner(conn);
        tokio::time::timeout(std::time::Duration::from_secs(10), fut)
            .await
            .map_err(|_| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "hy1 auth 超时",
                ))
            })?
    }

    async fn auth_inner(
        &self,
        conn: &quinn::Connection,
    ) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 控制流: {e}"))))?;
        tracing::debug!(target: "hy1", auth_len = self.auth.len(), send_bps = self.send_bps, recv_bps = self.recv_bps, "hy1: 发送认证");
        send.write_all(&[PROTOCOL_VERSION]).await.map_err(we)?;
        let mut hello = Vec::with_capacity(20 + self.auth.len());
        hello.extend_from_slice(&self.send_bps.to_be_bytes());
        hello.extend_from_slice(&self.recv_bps.to_be_bytes());
        hello.extend_from_slice(&(self.auth.len() as u16).to_be_bytes());
        hello.extend_from_slice(&self.auth);
        send.write_all(&hello).await.map_err(we)?;
        send.flush().await?;

        async fn rd(r: &mut quinn::RecvStream, b: &mut [u8]) -> Result<()> {
            r.read_exact(b)
                .await
                .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 读响应: {e}"))))
        }
        let mut ok = [0u8; 1];
        rd(&mut recv, &mut ok).await?;
        let mut rate = [0u8; 16];
        rd(&mut recv, &mut rate).await?;
        let mut msg_len = [0u8; 2];
        rd(&mut recv, &mut msg_len).await?;
        let msg_len = u16::from_be_bytes(msg_len) as usize;
        let mut msg = vec![0u8; msg_len];
        rd(&mut recv, &mut msg).await?;
        tracing::debug!(target: "hy1", ok = ok[0], "hy1: 收到 serverHello");
        if ok[0] == 0 {
            return Err(Error::ProtoMsg(format!(
                "hy1 认证失败: {}",
                String::from_utf8_lossy(&msg)
            )));
        }
        Ok((send, recv))
    }

    async fn get_or_connect_session(&self) -> Result<Arc<Hy1Session>> {
        let mut guard = self.session.lock().await;
        if let Some(ref s) = *guard {
            let need_hop = !self.port_ranges.is_empty()
                && s.created_at.elapsed() >= std::time::Duration::from_secs(self.hop_interval_secs);
            if s.is_alive() && !need_hop {
                return Ok(s.clone());
            }
        }
        let (conn, ep) = self.connect_quic().await?;
        let ctl_streams = self.auth(&conn).await?;
        let udp_demux = Arc::new(Hy1UdpDemuxer::new(conn.remote_address()));
        {
            let demux = udp_demux.clone();
            let c = conn.clone();
            tokio::spawn(async move { demux_task(c, demux).await });
        }
        let s = Arc::new(Hy1Session {
            conn,
            endpoint: ep,
            udp_demux,
            _ctl_streams: ctl_streams,
            created_at: std::time::Instant::now(),
        });
        *guard = Some(s.clone());
        Ok(s)
    }
}

impl Hysteria1Outbound {
    /// 探针用：暴露 QUIC 连接阶段
    pub async fn connect_quic_for_probe(&self) -> Result<(quinn::Connection, quinn::Endpoint)> {
        self.connect_quic().await
    }

    /// 探针用：暴露认证阶段
    pub async fn auth_for_probe(&self, conn: &quinn::Connection) -> Result<()> {
        self.auth(conn).await.map(|_| ())
    }
}

#[async_trait]
impl Outbound for Hysteria1Outbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn connect_stream(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn ProxyStream>> {
        for attempt in 0..2 {
            let sess = self.get_or_connect_session().await?;
            let (mut send, mut recv) = match sess.conn.open_bi().await {
                Ok(pair) => pair,
                Err(e) => {
                    *self.session.lock().await = None;
                    if attempt == 0 {
                        continue;
                    }
                    return Err(Error::Io(std::io::Error::other(format!(
                        "hy1 open_bi: {e}"
                    ))));
                }
            };
            // clientRequest{UDP=false, Host, Port}
            let host = dst.host.to_string();
            let mut req = Vec::with_capacity(host.len() + 8);
            req.push(0); // UDP = false
            req.extend_from_slice(&(host.len() as u16).to_be_bytes());
            req.extend_from_slice(host.as_bytes());
            req.extend_from_slice(&dst.port.to_be_bytes());
            if let Err(e) = send.write_all(&req).await {
                *self.session.lock().await = None;
                if attempt == 0 {
                    continue;
                }
                return Err(Error::Io(std::io::Error::other(format!("hy1 写请求: {e}"))));
            }
            // serverResponse{OK, UDPSessionID, MsgLen, Msg}
            let mut head = [0u8; 7];
            if let Err(e) = recv.read_exact(&mut head).await {
                *self.session.lock().await = None;
                if attempt == 0 {
                    continue;
                }
                return Err(Error::Io(std::io::Error::other(format!("hy1 读响应: {e}"))));
            }
            let msg_len = u16::from_be_bytes([head[5], head[6]]) as usize;
            let mut msg = vec![0u8; msg_len];
            if msg_len > 0 {
                recv.read_exact(&mut msg).await.map_err(re)?;
            }
            if head[0] == 0 {
                return Err(Error::ProtoMsg(format!(
                    "hy1 连接被拒绝: {}",
                    String::from_utf8_lossy(&msg)
                )));
            }
            return Ok(Box::new(crate::hysteria2::QuicBiStream { send, recv }));
        }
        Err(Error::ProtoMsg("hy1 连接重试失败".into()))
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn connect_packet(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn PacketConn>> {
        let sess = self.get_or_connect_session().await?;
        let (mut send, mut recv) = sess
            .conn
            .open_bi()
            .await
            .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 udp 流: {e}"))))?;
        // clientRequest{UDP=true, 空 Host, Port=0}
        let req = [1u8, 0, 0, 0, 0];
        send.write_all(&req).await.map_err(we)?;
        send.flush().await?;
        let mut head = [0u8; 7];
        recv.read_exact(&mut head).await.map_err(re)?;
        let msg_len = u16::from_be_bytes([head[5], head[6]]) as usize;
        let mut msg = vec![0u8; msg_len];
        if msg_len > 0 {
            recv.read_exact(&mut msg).await.map_err(re)?;
        }
        if head[0] == 0 {
            return Err(Error::ProtoMsg(format!(
                "hy1 UDP 会话被拒绝: {}",
                String::from_utf8_lossy(&msg)
            )));
        }
        let session_id = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
        let (tx, rx) = mpsc::channel(256);
        sess.udp_demux.register(session_id, tx).await;
        Ok(Box::new(Hy1UdpConn {
            conn: sess.conn.clone(),
            demux: sess.udp_demux.clone(),
            rx,
            session_id,
            msg_id: AtomicU16::new(1),
            target: dst.clone(),
        }))
    }

    fn remote_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }
}

// ---------------------------------------------------------------------------
// UDP：数据报收发 + 分片重组（对齐官方 defragger 语义）
// ---------------------------------------------------------------------------

struct Hy1UdpConn {
    conn: quinn::Connection,
    demux: Arc<Hy1UdpDemuxer>,
    rx: mpsc::Receiver<UdpPacket>,
    session_id: u32,
    msg_id: AtomicU16,
    /// 会话目标：域名目标时整条 UDP 关联都发往它，不能改用数据报里的 Fake-IP
    target: DstAddr,
}

impl Drop for Hy1UdpConn {
    fn drop(&mut self) {
        let demux = self.demux.clone();
        let session = self.session_id;
        tokio::spawn(async move {
            demux.unregister(session).await;
        });
    }
}

#[async_trait]
impl PacketConn for Hy1UdpConn {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        let msg_id = self.msg_id.fetch_add(1, Ordering::Relaxed).max(1);
        // 目标地址统一由会话目标裁决：Fake-IP 场景下数据报里的 198.18.x.x 只在
        // 本机有意义，原样发出去远端必然黑洞。域名直接交给服务端解析。
        let dst = vp_core::effective_udp_dst(&self.target, pkt);
        let host = dst.host.to_string();
        let max_dg = self.conn.max_datagram_size().unwrap_or(0);
        for msg in frag_hy1_udp_message(self.session_id, &host, dst.port, msg_id, &pkt.data, max_dg)
        {
            self.conn
                .send_datagram(msg)
                .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 datagram: {e}"))))?;
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<UdpPacket> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| Error::Io(std::io::Error::other("hy1 udp 接收通道已关闭")))
    }
}

type DemuxMap = Mutex<HashMap<u32, mpsc::Sender<UdpPacket>>>;

pub struct Hy1UdpDemuxer {
    map: DemuxMap,
    /// QUIC 连接对端（作为 UdpPacket.src）
    remote: SocketAddr,
    /// 分片重组：(session, msg_id) → 聚合状态
    frags: Mutex<HashMap<(u32, u16), FragState>>,
}

struct FragState {
    count: u8,
    parts: Vec<Option<Vec<u8>>>,
    host: String,
    port: u16,
}

impl Hy1UdpDemuxer {
    pub fn new(remote: SocketAddr) -> Self {
        Hy1UdpDemuxer {
            map: Mutex::new(HashMap::new()),
            remote,
            frags: Mutex::new(HashMap::new()),
        }
    }

    pub async fn register(&self, session: u32, tx: mpsc::Sender<UdpPacket>) {
        self.map.lock().await.insert(session, tx);
    }

    pub async fn unregister(&self, session: u32) {
        self.map.lock().await.remove(&session);
        self.frags.lock().await.retain(|k, _| k.0 != session);
    }

    async fn dispatch(&self, session: u32, host: String, port: u16, data: Vec<u8>) {
        let addr = parse_socket_addr_lenient(&host, port, self.remote.ip());
        let tx = self.map.lock().await.get(&session).cloned();
        if let Some(tx) = tx {
            let _ = tx
                .send(UdpPacket {
                    src: self.remote,
                    dst: addr,
                    data: bytes::Bytes::from(data),
                })
                .await;
        }
    }
}

async fn demux_task(conn: quinn::Connection, demux: Arc<Hy1UdpDemuxer>) {
    // read_datagram 出错即连接已关，循环自然结束
    while let Ok(buf) = conn.read_datagram().await {
        let Some((session, host, port, msg_id, frag_id, frag_count, data)) =
            parse_udp_message(&buf)
        else {
            continue;
        };
        if frag_count <= 1 {
            demux.dispatch(session, host, port, data).await;
            continue;
        }
        if frag_id >= frag_count {
            continue;
        }
        // 分片重组
        let key = (session, msg_id);
        let mut frags = demux.frags.lock().await;
        let complete = {
            let entry = frags.entry(key).or_insert_with(|| FragState {
                count: frag_count,
                parts: (0..frag_count).map(|_| None).collect(),
                host: host.clone(),
                port,
            });
            if entry.count != frag_count || entry.parts[frag_id as usize].is_some() {
                // 冲突/重复：丢弃本轮分片
                frags.remove(&key);
                None
            } else {
                entry.parts[frag_id as usize] = Some(data);
                if entry.parts.iter().all(|p| p.is_some()) {
                    let st = frags.remove(&key).unwrap();
                    let mut data = Vec::new();
                    for p in st.parts.into_iter().flatten() {
                        data.extend_from_slice(&p);
                    }
                    Some((st.host, st.port, data))
                } else {
                    None
                }
            }
        };
        if let Some((host, port, data)) = complete {
            demux.dispatch(session, host, port, data).await;
        }
    }
}

/// 解析 udpMessage：返回 (session, host, port, msg_id, frag_id, frag_count, data)
type UdpMsgParts = (u32, String, u16, u16, u8, u8, Vec<u8>);

fn parse_udp_message(buf: &[u8]) -> Option<UdpMsgParts> {
    if buf.len() < 4 + 2 {
        return None;
    }
    let session = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let mut pos = 4;
    let host_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    if buf.len() < pos + host_len + 2 + 2 + 1 + 1 + 2 {
        return None;
    }
    let host = String::from_utf8_lossy(&buf[pos..pos + host_len]).into_owned();
    pos += host_len;
    let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    let msg_id = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    let frag_id = buf[pos];
    pos += 1;
    let frag_count = buf[pos];
    pos += 1;
    let data_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    if buf.len() < pos + data_len {
        return None;
    }
    Some((
        session,
        host,
        port,
        msg_id,
        frag_id,
        frag_count,
        buf[pos..pos + data_len].to_vec(),
    ))
}

// ---------------------------------------------------------------------------
// 传输封装：XPlus / wechat-video 混淆 UDP socket（出站与入站共用）
// ---------------------------------------------------------------------------

fn parse_socket_addr_lenient(host: &str, port: u16, fallback_ip: IpAddr) -> SocketAddr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return SocketAddr::new(ip, port);
    }
    if let Ok(addr) = format!("{host}:{port}").parse::<SocketAddr>() {
        return addr;
    }
    SocketAddr::new(fallback_ip, port)
}

fn frag_hy1_udp_message(
    session_id: u32,
    host: &str,
    port: u16,
    msg_id: u16,
    data: &[u8],
    max_datagram: usize,
) -> Vec<bytes::Bytes> {
    let head_len = 4 + 2 + host.len() + 2 + 2 + 1 + 1 + 2;
    let max = if max_datagram == 0 {
        usize::MAX
    } else {
        max_datagram
    };
    let frags = if data.is_empty() {
        vec![(0u8, 1u8, data)]
    } else {
        crate::hysteria2::split_frags(data, head_len, max)
    };
    frags
        .into_iter()
        .map(|(fid, fc, part)| {
            let mut m = Vec::with_capacity(head_len + part.len());
            m.extend_from_slice(&session_id.to_be_bytes());
            m.extend_from_slice(&(host.len() as u16).to_be_bytes());
            m.extend_from_slice(host.as_bytes());
            m.extend_from_slice(&port.to_be_bytes());
            m.extend_from_slice(&msg_id.to_be_bytes());
            m.push(fid);
            m.push(fc);
            m.extend_from_slice(&(part.len() as u16).to_be_bytes());
            m.extend_from_slice(part);
            bytes::Bytes::from(m)
        })
        .collect()
}

struct Hy1UdpSocket {
    sock: Arc<tokio::net::UdpSocket>,
    obfs: Option<Arc<XPlusObfs>>,
    wechat_video: bool,
    wechat_sn: AtomicU32,
    recv_buf: std::sync::Mutex<Vec<u8>>,
}

impl std::fmt::Debug for Hy1UdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy1UdpSocket")
            .field("wechat_video", &self.wechat_video)
            .field("has_obfs", &self.obfs.is_some())
            .finish()
    }
}

impl Hy1UdpSocket {
    fn new(sock: tokio::net::UdpSocket, obfs: Option<Arc<XPlusObfs>>, wechat_video: bool) -> Self {
        let mut rnd = [0u8; 4];
        vp_common::rand_bytes(&mut rnd);
        let init_sn = u32::from_be_bytes(rnd) & 0xFFFF;
        Hy1UdpSocket {
            sock: Arc::new(sock),
            obfs,
            wechat_video,
            wechat_sn: AtomicU32::new(init_sn),
            recv_buf: std::sync::Mutex::new(vec![0u8; 65_535]),
        }
    }

    fn encode_packet(&self, plain: &[u8]) -> Vec<u8> {
        let mut out = if let Some(ref obfs) = self.obfs {
            let mut salt = [0u8; 16];
            vp_common::rand_bytes(&mut salt);
            if self.wechat_video {
                let mut v = Vec::with_capacity(WECHAT_HEADER_LEN + 16 + plain.len());
                v.extend_from_slice(&WECHAT_HEAD_PREFIX);
                let sn = self.wechat_sn.fetch_add(1, Ordering::Relaxed);
                v.extend_from_slice(&sn.to_be_bytes());
                v.extend_from_slice(&WECHAT_HEAD_SUFFIX);
                v.extend_from_slice(&obfs.obfuscate(plain, &salt));
                v
            } else {
                obfs.obfuscate(plain, &salt)
            }
        } else if self.wechat_video {
            let mut v = Vec::with_capacity(WECHAT_HEADER_LEN + plain.len());
            v.extend_from_slice(&WECHAT_HEAD_PREFIX);
            let sn = self.wechat_sn.fetch_add(1, Ordering::Relaxed);
            v.extend_from_slice(&sn.to_be_bytes());
            v.extend_from_slice(&WECHAT_HEAD_SUFFIX);
            v.extend_from_slice(plain);
            v
        } else {
            plain.to_vec()
        };
        if out.is_empty() && plain.is_empty() {
            out.clear();
        }
        out
    }

    fn decode_packet(&self, raw: &[u8], out: &mut [u8]) -> Option<usize> {
        let body = if self.wechat_video {
            if raw.len() <= WECHAT_HEADER_LEN {
                return None;
            }
            &raw[WECHAT_HEADER_LEN..]
        } else {
            raw
        };
        if let Some(ref obfs) = self.obfs {
            if body.len() <= 16 {
                return None;
            }
            let ks = obfs.keystream(&body[..16]);
            let cipher = &body[16..];
            let cap = out.len().min(cipher.len());
            for (i, b) in cipher.iter().take(cap).enumerate() {
                out[i] = b ^ ks[i % 32];
            }
            Some(cap)
        } else {
            let cap = out.len().min(body.len());
            out[..cap].copy_from_slice(&body[..cap]);
            Some(cap)
        }
    }
}

impl quinn::AsyncUdpSocket for Hy1UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        #[derive(Debug)]
        struct Poller {
            sock: Arc<tokio::net::UdpSocket>,
        }
        impl quinn::UdpPoller for Poller {
            fn poll_writable(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                self.sock.poll_send_ready(cx)
            }
        }
        Box::pin(Poller {
            sock: self.sock.clone(),
        })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let payload = self.encode_packet(transmit.contents.as_ref());
        self.sock.try_send_to(&payload, transmit.destination)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            ready!(self.sock.poll_recv_ready(cx))?;
            let mut tmp = self.recv_buf.lock().unwrap();
            match self.sock.try_recv_from(&mut tmp) {
                Ok((n, from)) => {
                    if bufs.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let Some(cap) = self.decode_packet(&tmp[..n], &mut bufs[0]) else {
                        continue;
                    };
                    meta[0] = quinn::udp::RecvMeta {
                        addr: from,
                        len: cap,
                        stride: cap,
                        dst_ip: None,
                        ecn: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    // WouldBlock 已清除 Tokio 就绪标志；必须继续 loop 调用 poll_recv_ready(cx) 注册 waker！
                    continue;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}

// ---------------------------------------------------------------------------
// 服务端入站（Hysteria1Inbound）
// ---------------------------------------------------------------------------

pub struct Hysteria1Inbound {
    bind: String,
    port: u16,
    tag: Arc<str>,
    passwords: Arc<HashSet<String>>,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    user_manager: Option<Arc<vp_core::UserManager>>,
    obfs: Option<Arc<XPlusObfs>>,
    wechat_video: bool,
    alpn: Vec<String>,
    gate: Option<Arc<vp_core::InboundGate>>,
}

impl Hysteria1Inbound {
    #[allow(clippy::too_many_arguments)]
    pub fn with_gate(
        bind: &str,
        port: u16,
        tag: &str,
        passwords: &[String],
        cert_pem: Vec<u8>,
        key_pem: Vec<u8>,
        user_manager: Option<Arc<vp_core::UserManager>>,
        obfs_password: Option<&str>,
        protocol: Option<&str>,
        alpn: Vec<String>,
        gate: Option<Arc<vp_core::InboundGate>>,
    ) -> Result<Self> {
        let proto = protocol
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("udp");
        let wechat_video = match proto.to_ascii_lowercase().as_str() {
            "udp" => false,
            "wechat-video" | "wechat_video" => true,
            other => {
                return Err(Error::Unsupported(format!(
                    "hysteria v1 listener protocol {other:?} 暂不支持（仅支持 udp / wechat-video）"
                )));
            }
        };
        Ok(Hysteria1Inbound {
            bind: bind.into(),
            port,
            tag: tag.into(),
            passwords: Arc::new(
                passwords
                    .iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
            ),
            cert_pem,
            key_pem,
            user_manager,
            obfs: obfs_password
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|p| Arc::new(XPlusObfs::new(p.as_bytes()))),
            wechat_video,
            alpn,
            gate,
        })
    }
}

#[async_trait]
impl Inbound for Hysteria1Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(self: Arc<Self>, ctx: InboundCtx) -> Result<u16> {
        let certs: Vec<_> = rustls_pemfile::certs(&mut &self.cert_pem[..])
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| Error::Config(format!("hy1 证书: {e}")))?;
        let key = rustls_pemfile::private_key(&mut &self.key_pem[..])
            .map_err(|e| Error::Config(format!("hy1 私钥: {e}")))?
            .ok_or(Error::Config("hy1 缺私钥".into()))?;
        let mut crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| Error::Config(format!("hy1 tls: {e}")))?;
        crypto.alpn_protocols = if self.alpn.is_empty() {
            vec![b"h3".to_vec(), b"hysteria".to_vec()]
        } else {
            self.alpn
                .iter()
                .map(|s| s.trim().as_bytes().to_vec())
                .filter(|v| !v.is_empty())
                .collect()
        };
        let mut scfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
                .map_err(|e| Error::Config(format!("hy1 server cfg: {e}")))?,
        ));
        let mut t = quinn::TransportConfig::default();
        t.datagram_receive_buffer_size(Some(1 << 20));
        scfg.transport_config(Arc::new(t));

        let bind_addr: SocketAddr = format!("{}:{}", self.bind, self.port)
            .parse()
            .unwrap_or_else(|_| {
                SocketAddr::new(std::net::IpAddr::V4([0, 0, 0, 0].into()), self.port)
            });
        let endpoint = if self.obfs.is_some() || self.wechat_video {
            let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
            let wrapped = Arc::new(Hy1UdpSocket::new(
                sock,
                self.obfs.clone(),
                self.wechat_video,
            ));
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(scfg),
                wrapped,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 server ep: {e}"))))?
        } else {
            quinn::Endpoint::server(scfg, bind_addr)?
        };
        let bound = endpoint.local_addr()?.port();
        let this = self.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let remote_addr = incoming.remote_address();
                if let Some(ref g) = this.gate {
                    if !g.check_accept(remote_addr.ip()) {
                        continue;
                    }
                }
                let Ok(conn) = incoming.await else { continue };
                let this = this.clone();
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = this.serve_conn(conn, &ctx).await {
                        tracing::debug!(target: "hy1", "hy1 连接结束: {e}");
                    }
                });
            }
        });
        Ok(bound)
    }
}

impl Hysteria1Inbound {
    async fn send_server_hello(
        send: &mut quinn::SendStream,
        ok: bool,
        send_bps: u64,
        recv_bps: u64,
        msg: &str,
    ) {
        let mut resp = Vec::with_capacity(19 + msg.len());
        resp.push(u8::from(ok));
        resp.extend_from_slice(&send_bps.to_be_bytes());
        resp.extend_from_slice(&recv_bps.to_be_bytes());
        resp.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        resp.extend_from_slice(msg.as_bytes());
        let _ = send.write_all(&resp).await;
        let _ = send.flush().await;
    }

    async fn send_server_response(
        send: &mut quinn::SendStream,
        ok: bool,
        udp_session_id: u32,
        msg: &str,
    ) {
        let mut resp = Vec::with_capacity(7 + msg.len());
        resp.push(u8::from(ok));
        resp.extend_from_slice(&udp_session_id.to_be_bytes());
        resp.extend_from_slice(&(msg.len() as u16).to_be_bytes());
        resp.extend_from_slice(msg.as_bytes());
        let _ = send.write_all(&resp).await;
        let _ = send.flush().await;
    }

    async fn serve_conn(self: Arc<Self>, conn: quinn::Connection, ctx: &InboundCtx) -> Result<()> {
        // 控制流必须首先建立并完成认证
        let (mut ctl_send, mut ctl_recv) =
            tokio::time::timeout(std::time::Duration::from_secs(10), conn.accept_bi())
                .await
                .map_err(|_| Error::Proto("hy1 等待控制流超时"))?
                .map_err(|e| Error::Io(std::io::Error::other(format!("hy1 accept ctl: {e}"))))?;

        let mut ver = [0u8; 1];
        ctl_recv.read_exact(&mut ver).await.map_err(re)?;
        if ver[0] != PROTOCOL_VERSION {
            Self::send_server_hello(&mut ctl_send, false, 0, 0, "unsupported version").await;
            return Err(Error::Proto("hy1 协议版本不匹配"));
        }
        let mut hello = [0u8; 18];
        ctl_recv.read_exact(&mut hello).await.map_err(re)?;
        let client_send_bps = u64::from_be_bytes(hello[0..8].try_into().unwrap());
        let client_recv_bps = u64::from_be_bytes(hello[8..16].try_into().unwrap());
        let auth_len = u16::from_be_bytes([hello[16], hello[17]]) as usize;
        if auth_len > 4096 {
            Self::send_server_hello(&mut ctl_send, false, 0, 0, "auth too long").await;
            return Err(Error::Proto("hy1 auth 长度超限"));
        }
        let mut auth = vec![0u8; auth_len];
        if auth_len > 0 {
            ctl_recv.read_exact(&mut auth).await.map_err(re)?;
        }
        if client_send_bps == 0 || client_recv_bps == 0 {
            Self::send_server_hello(&mut ctl_send, false, 0, 0, "invalid rate from client").await;
            return Err(Error::Proto("hy1 客户端速率非法（不可为 0）"));
        }

        let got_auth = String::from_utf8_lossy(&auth).into_owned();
        let mut matched_account: Option<Arc<vp_core::UserAccount>> = None;
        if let Some(ref um) = self.user_manager {
            if let Some(acc) = um
                .get_user(&got_auth)
                .or_else(|| um.get_user_by_target(&got_auth))
            {
                if acc.is_quota_exceeded() {
                    Self::send_server_hello(&mut ctl_send, false, 0, 0, "quota exceeded").await;
                    return Err(Error::ProtoMsg(format!(
                        "hy1 用户 {} 流量超额",
                        acc.username
                    )));
                }
                matched_account = Some(acc);
            }
        }
        let auth_ok = if self.user_manager.is_some() {
            matched_account.is_some()
        } else {
            !self.passwords.is_empty() && self.passwords.contains(&got_auth)
        };
        if !auth_ok {
            Self::send_server_hello(&mut ctl_send, false, 0, 0, "auth failed").await;
            return Err(Error::Proto("hy1 认证失败"));
        }
        if let Some(ref g) = self.gate {
            g.mark_authenticated(conn.remote_address().ip());
        }

        Self::send_server_hello(
            &mut ctl_send,
            true,
            client_recv_bps.max(125_000),
            client_send_bps.max(125_000),
            "",
        )
        .await;
        // 保持控制流与连接同生命周期
        let _ctl_keep = (ctl_send, ctl_recv);

        let mut udp_sessions: crate::hysteria2::UdpSessions<u32, DstAddr> = HashMap::new();
        let next_udp_sid = AtomicU32::new(1);

        loop {
            tokio::select! {
                bi = conn.accept_bi() => {
                    let Ok((send, recv)) = bi else { break };
                    let this = self.clone();
                    let ctx = ctx.clone();
                    let conn_c = conn.clone();
                    let acc_c = matched_account.clone();
                    let sid = next_udp_sid.fetch_add(1, Ordering::Relaxed).max(1);
                    tokio::spawn(async move {
                        this.serve_request(recv, send, &conn_c, &ctx, acc_c, sid).await;
                    });
                }
                dg = conn.read_datagram() => {
                    let Ok(dg) = dg else { break };
                    let Some((session, host, port, msg_id, frag_id, frag_count, data)) =
                        parse_udp_message(&dg)
                    else {
                        continue;
                    };
                    if let Some(ref u) = matched_account {
                        if u.is_quota_exceeded() {
                            break;
                        }
                        u.add_up(data.len() as u64);
                    }
                    let dst = host
                        .parse::<IpAddr>()
                        .map(|ip| DstAddr::ip(ip, port))
                        .unwrap_or_else(|_| DstAddr::new(host, port));
                    let (tx, defrag) = crate::hysteria2::udp_session(&mut udp_sessions, session, || {
                        let conn_c = conn.clone();
                        let user_c = matched_account.clone();
                        let mut reply_msg_id = 0u16;
                        move |from: SocketAddr, payload: &[u8]| {
                            if let Some(ref u) = user_c {
                                u.add_down(payload.len() as u64);
                            }
                            reply_msg_id = reply_msg_id.wrapping_add(1).max(1);
                            let max_dg = conn_c.max_datagram_size().unwrap_or(0);
                            let from_host = from.ip().to_string();
                            for frag in frag_hy1_udp_message(
                                session,
                                &from_host,
                                from.port(),
                                reply_msg_id,
                                payload,
                                max_dg,
                            ) {
                                let _ = conn_c.send_datagram(frag);
                            }
                            conn_c.close_reason().is_none()
                        }
                    });
                    let total = frag_count.max(1);
                    if let Some(whole) = defrag.feed(
                        msg_id,
                        frag_id,
                        total,
                        Some(dst),
                        bytes::Bytes::from(data),
                    ) {
                        let _ = tx.try_send(whole);
                    }
                }
            }
        }
        Ok(())
    }

    async fn serve_request(
        &self,
        mut recv: quinn::RecvStream,
        mut send: quinn::SendStream,
        conn: &quinn::Connection,
        ctx: &InboundCtx,
        user: Option<Arc<vp_core::UserAccount>>,
        udp_sid: u32,
    ) {
        let mut head = [0u8; 3];
        if recv.read_exact(&mut head).await.is_err() {
            return;
        }
        let is_udp = head[0] != 0;
        let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
        if host_len > 1024 {
            Self::send_server_response(&mut send, false, 0, "host too long").await;
            return;
        }
        let mut rest = vec![0u8; host_len + 2];
        if recv.read_exact(&mut rest).await.is_err() {
            return;
        }
        let host = String::from_utf8_lossy(&rest[..host_len]).into_owned();
        let port = u16::from_be_bytes([rest[host_len], rest[host_len + 1]]);

        if is_udp {
            Self::send_server_response(&mut send, true, udp_sid, "").await;
            // 维持该控制子流直到对端关闭 UDP 会话
            let mut buf = [0u8; 256];
            while matches!(recv.read(&mut buf).await, Ok(Some(n)) if n > 0) {}
            return;
        }

        if port == 0 {
            Self::send_server_response(&mut send, false, 0, "invalid port").await;
            return;
        }
        let dst = host
            .parse::<IpAddr>()
            .map(|ip| DstAddr::ip(ip, port))
            .unwrap_or_else(|_| DstAddr::new(host, port));
        let src = conn.remote_address();
        let mut sess = Session::new_tcp(self.tag.clone(), Some(src), dst.clone());
        if let Some(ref u) = user {
            sess.inbound_user = Some(u.username.clone());
        }
        let res = ctx.router.pick(&sess).await;
        let rule_tag = res.rule.as_ref().map(|r| r.rule.clone());
        let chain_tag = if res.outbound.name() != res.via.as_ref() {
            format!("{}[{}]", res.via, res.outbound.name())
        } else {
            res.outbound.name().to_string()
        };

        match res.outbound.connect_stream(&sess, &dst).await {
            Ok(remote) => {
                Self::send_server_response(&mut send, true, 0, "").await;
                let client: Box<dyn ProxyStream> =
                    Box::new(crate::hysteria2::QuicBiStream { send, recv });
                let meta = vp_core::ConnMeta {
                    id: sess.id,
                    inbound: sess.inbound.clone(),
                    network: "tcp",
                    host: dst.host.to_string(),
                    dst_port: dst.port,
                    src: Some(src.to_string()),
                    process: None,
                    user: user.as_ref().map(|u| u.username.clone()),
                    rule: rule_tag,
                    chain: Some(chain_tag.into()),
                    start: vp_common::now_millis(),
                };
                let hook = RelayHook {
                    table: Some(ctx.conns.clone()),
                    meta: Some(meta),
                    stats: Some(ctx.stats.clone()),
                    user: user.clone(),
                    limiter: user.as_ref().and_then(|u| u.limiter.clone()),
                    brutal: user.as_ref().and_then(|u| u.brutal_pacer.clone()),
                };
                let _ = relay(client, remote, hook).await;
            }
            Err(e) => {
                tracing::debug!(target: "hy1", "hy1 目标连接失败: {e}");
                Self::send_server_response(&mut send, false, 0, &e.to_string()).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 客户端 TLS/QUIC 配置
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Hy1NoVerify;

impl rustls::client::danger::ServerCertVerifier for Hy1NoVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _t: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

// ---------------------------------------------------------------------------
// 测试：最小 v1 服务端 + 回环
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use vp_core::Session;

    /// 测试用最小 Hysteria v1 服务端（与官方线上格式逐字对齐）
    async fn spawn_test_server() -> (u16, std::net::SocketAddr) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // echo 源站（TCP）
        let tcp_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_tcp_port = tcp_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // echo 源站（UDP）
        let udp = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_addr = udp.local_addr().unwrap();
        tokio::spawn({
            let udp = udp.clone();
            async move {
                let mut b = [0u8; 2048];
                while let Ok((n, from)) = udp.recv_from(&mut b).await {
                    let mut r = b"echo:".to_vec();
                    r.extend_from_slice(&b[..n]);
                    let _ = udp.send_to(&r, from).await;
                }
            }
        });

        // quinn 服务端（自签，ALPN hysteria）
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certs: Vec<_> = rustls_pemfile::certs(&mut cert.cert.pem().as_bytes())
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        let key = rustls_pemfile::private_key(&mut cert.key_pair.serialize_pem().as_bytes())
            .unwrap()
            .unwrap();
        let mut crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        crypto.alpn_protocols = vec![b"hysteria".to_vec()];
        let mut scfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(crypto).unwrap(),
        ));
        let mut t = quinn::TransportConfig::default();
        t.datagram_receive_buffer_size(Some(1 << 20));
        scfg.transport_config(Arc::new(t));
        let endpoint = quinn::Endpoint::server(scfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let port = endpoint.local_addr().unwrap().port();

        tokio::spawn(async move {
            let udp_sessions = std::sync::Arc::new(std::sync::Mutex::new(0u32));
            while let Some(incoming) = endpoint.accept().await {
                let Ok(conn) = incoming.await else { continue };
                let udp_sessions = udp_sessions.clone();
                tokio::spawn(async move {
                    // 控制流：版本 + clientHello <- serverHello
                    let Ok(mut ctl) = conn.accept_bi().await else {
                        return;
                    };
                    let mut ver = [0u8; 1];
                    if ctl.1.read_exact(&mut ver).await.is_err() {
                        return;
                    }
                    assert_eq!(ver[0], PROTOCOL_VERSION);
                    let mut hello = [0u8; 18];
                    if ctl.1.read_exact(&mut hello).await.is_err() {
                        return;
                    }
                    let auth_len = u16::from_be_bytes([hello[16], hello[17]]) as usize;
                    let mut auth = vec![0u8; auth_len];
                    if auth_len > 0 && ctl.1.read_exact(&mut auth).await.is_err() {
                        return;
                    }
                    // serverHello{OK=1, rate 0/0, msg ""}
                    let _ = ctl.0.write_all(&[1u8]).await;
                    let _ = ctl.0.write_all(&[0u8; 18]).await;
                    let _ = ctl.0.write_all(&[0u8; 2]).await;
                    let _ = ctl.0.flush().await;

                    // 数据流
                    loop {
                        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
                            break;
                        };
                        let mut head = [0u8; 3];
                        if recv.read_exact(&mut head).await.is_err() {
                            break;
                        }
                        let is_udp = head[0] == 1;
                        let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
                        let mut rest = vec![0u8; host_len + 2];
                        if recv.read_exact(&mut rest).await.is_err() {
                            break;
                        }
                        if !is_udp {
                            // TCP：重定向到 echo 源站
                            let port = u16::from_be_bytes([rest[host_len], rest[host_len + 1]]);
                            // serverResponse{OK=1, session 0, msg ""}
                            let _ = send.write_all(&[1u8]).await;
                            let _ = send.write_all(&[0u8; 6]).await;
                            let _ = send.flush().await;
                            let up_port = if port == 1 { echo_tcp_port } else { port };
                            let Ok(origin) =
                                tokio::net::TcpStream::connect(("127.0.0.1", up_port)).await
                            else {
                                continue;
                            };
                            let (mut or, mut ow) = origin.into_split();
                            // 双向搬运各起独立任务，accept 循环立即返回受理下一条流
                            tokio::spawn(async move {
                                let mut b = [0u8; 4096];
                                loop {
                                    match or.read(&mut b).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            if send.write_all(&b[..n]).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                            tokio::spawn(async move {
                                let mut b = [0u8; 4096];
                                loop {
                                    match recv.read(&mut b).await {
                                        Ok(Some(0)) | Ok(None) | Err(_) => break,
                                        Ok(Some(n)) => {
                                            if ow.write_all(&b[..n]).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                        } else {
                            // UDP 会话：分配 session id
                            let sid = {
                                let mut m = udp_sessions.lock().unwrap();
                                *m += 1;
                                *m
                            };
                            // serverResponse{OK=1, UDPSessionID, msg ""}
                            let mut resp = vec![1u8];
                            resp.extend_from_slice(&sid.to_be_bytes());
                            resp.extend_from_slice(&[0u8; 2]);
                            let _ = send.write_all(&resp).await;
                            let _ = send.flush().await;
                            // 会话维持：读数据报并回显
                            let c = conn.clone();
                            tokio::spawn(async move {
                                while let Ok(buf) = c.read_datagram().await {
                                    let Some((_s, host, port, _mid, _fid, _fc, data)) =
                                        parse_udp_message(&buf)
                                    else {
                                        continue;
                                    };
                                    let mut r = b"echo:".to_vec();
                                    r.extend_from_slice(&data);
                                    let mut m = Vec::new();
                                    m.extend_from_slice(&sid.to_be_bytes());
                                    m.extend_from_slice(&(host.len() as u16).to_be_bytes());
                                    m.extend_from_slice(host.as_bytes());
                                    m.extend_from_slice(&port.to_be_bytes());
                                    m.extend_from_slice(&1u16.to_be_bytes());
                                    m.push(0);
                                    m.push(1);
                                    m.extend_from_slice(&(r.len() as u16).to_be_bytes());
                                    m.extend_from_slice(&r);
                                    let _ = c.send_datagram(bytes::Bytes::from(m));
                                }
                            });
                        }
                    }
                });
            }
        });

        (port, udp_addr)
    }

    async fn hy1_udp_roundtrip(out: &Hysteria1Outbound, udp_port: u16) {
        let sess = Session::new_tcp(
            "t".into(),
            None,
            DstAddr::ip("127.0.0.1".parse().unwrap(), udp_port),
        );
        let dst = DstAddr::ip("127.0.0.1".parse().unwrap(), udp_port);
        let mut pc = out.connect_packet(&sess, &dst).await.unwrap();
        let pkt = UdpPacket {
            src: "127.0.0.1:1".parse().unwrap(),
            dst: "127.0.0.1:5353".parse().unwrap(),
            data: bytes::Bytes::from_static(b"hy1-udp"),
        };
        pc.send(&pkt).await.unwrap();
        let got = pc.recv().await.unwrap();
        assert_eq!(&got.data[..], &b"echo:hy1-udp"[..]);
    }

    #[tokio::test]
    async fn hysteria1_loopback() {
        use tokio::io::AsyncWriteExt;
        let (port, udp_addr) = spawn_test_server().await;
        let udp_port = udp_addr.port();

        // Clash Premium 风格：auth-str 即密码；alpn 列表（含非 hysteria 项）
        let out = Hysteria1Outbound::new(&vp_config::Hysteria1Cfg {
            server: "127.0.0.1".into(),
            port,
            ports: None,
            hop_interval: None,
            auth_str: Some("s3cret".into()),
            auth: None,
            up: Some(10),
            down: Some(50),
            protocol: None,
            obfs: None,
            obfs_password: None,
            sni: None,
            alpn: vec!["h3".into()],
            skip_cert_verify: true,
        })
        .unwrap();

        // TCP（dst 端口 1 → 测试服务端重定向到 echo 源站）
        let dst = DstAddr::ip("127.0.0.1".parse().unwrap(), 1);
        let sess = Session::new_tcp("t".into(), None, dst.clone());
        let mut s = out.connect_stream(&sess, &dst).await.unwrap();
        s.write_all(b"ping-hy1").await.unwrap();
        let mut buf = [0u8; 8];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-hy1");

        // UDP
        hy1_udp_roundtrip(&out, udp_port).await;
    }

    #[tokio::test]
    async fn hysteria1_obfs_mismatch_fails() {
        // 客户端带混淆、服务端无混淆 → QUIC 握手必须失败（防假通过）
        let (port, _udp_addr) = spawn_test_server().await;
        let out = Hysteria1Outbound::new(&vp_config::Hysteria1Cfg {
            server: "127.0.0.1".into(),
            port,
            ports: None,
            hop_interval: None,
            auth_str: Some("s3cret".into()),
            auth: None,
            up: None,
            down: None,
            protocol: None,
            obfs: Some("obfspass".into()),
            obfs_password: None,
            sni: None,
            alpn: Vec::new(),
            skip_cert_verify: true,
        })
        .unwrap();
        let dst = DstAddr::ip("127.0.0.1".parse().unwrap(), 1);
        let sess = Session::new_tcp("t".into(), None, dst.clone());
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(20),
                out.connect_stream(&sess, &dst)
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn hysteria1_wechat_video_obfs_roundtrip() {
        let sock_std = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock_std.set_nonblocking(true).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let sock = tokio::net::UdpSocket::from_std(sock_std).unwrap();
            let wrap = Hy1UdpSocket::new(sock, Some(Arc::new(XPlusObfs::new(b"xplus-pw"))), true);
            let plain = b"hello-hy1-quic-payload";
            let encoded = wrap.encode_packet(plain);
            assert!(encoded.len() > WECHAT_HEADER_LEN + 16);
            assert_eq!(&encoded[0..2], &WECHAT_HEAD_PREFIX);
            assert_eq!(&encoded[6..13], &WECHAT_HEAD_SUFFIX);
            let mut decoded = [0u8; 128];
            let n = wrap.decode_packet(&encoded, &mut decoded).expect("decode");
            assert_eq!(&decoded[..n], plain);
        });
    }

    #[test]
    fn hysteria1_default_nonzero_rates_and_unsupported_faketcp() {
        let out = Hysteria1Outbound::new(&vp_config::Hysteria1Cfg {
            server: "127.0.0.1".into(),
            port: 443,
            ports: None,
            hop_interval: None,
            auth_str: Some("pw".into()),
            auth: None,
            up: Some(0),
            down: None,
            protocol: Some("wechat-video".into()),
            obfs: None,
            obfs_password: None,
            sni: Some("".into()),
            alpn: Vec::new(),
            skip_cert_verify: true,
        })
        .unwrap();
        assert!(out.send_bps > 0);
        assert!(out.recv_bps > 0);
        assert!(out.wechat_video);
        assert_eq!(out.sni, "127.0.0.1");

        let err = Hysteria1Outbound::new(&vp_config::Hysteria1Cfg {
            server: "127.0.0.1".into(),
            port: 443,
            ports: None,
            hop_interval: None,
            auth_str: Some("pw".into()),
            auth: None,
            up: None,
            down: None,
            protocol: Some("faketcp".into()),
            obfs: None,
            obfs_password: None,
            sni: None,
            alpn: Vec::new(),
            skip_cert_verify: true,
        });
        assert!(err.is_err());
    }
}
