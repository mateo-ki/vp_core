//! SOCKS5 与 Shadowsocks 的 UDP 出站（PacketConn 实现）。

use std::sync::Arc;

use async_trait::async_trait;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;

use vp_common::addr::{decode_socks_addr, encode_socks_addr};
use vp_common::{DstAddr, Error, Result};
use vp_core::stream::{PacketConn, PacketSend, UdpPacket};

// ---------------------------------------------------------------------------
// SOCKS5 UDP
// ---------------------------------------------------------------------------

/// SOCKS5 UDP ASSOCIATE 客户端：
/// 控制连接保持存活；数据经中继地址以 socks-udp 报文收发。
pub struct Socks5PacketConn {
    /// 控制连接（drop 即结束关联）
    _ctrl: TcpStream,
    relay: Arc<UdpSocket>,
    /// 会话目标：域名目标时下发域名，不能把 Fake-IP 发给代理服务端
    target: DstAddr,
    /// 会话级复用接收缓冲（#08）
    recv_buf: vp_common::UdpRecvBuf,
}

pub async fn socks5_udp_connect(
    server: &str,
    port: u16,
    username: &Option<String>,
    password: &Option<String>,
    target: DstAddr,
) -> Result<Socks5PacketConn> {
    let mut ctrl =
        vp_transport::dial_tcp_multi(server, port, std::time::Duration::from_secs(8)).await?;
    // 握手（同 TCP 流程，目标为 0.0.0.0:0）
    let has_auth = username.is_some();
    if has_auth {
        ctrl.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        ctrl.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut b = [0u8; 2];
    ctrl.read_exact(&mut b).await?;
    if b[1] == 0x02 {
        let u = username.as_deref().unwrap_or("");
        let p = password.as_deref().unwrap_or("");
        let mut auth = vec![0x01, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        ctrl.write_all(&auth).await?;
        let mut r = [0u8; 2];
        ctrl.read_exact(&mut r).await?;
        if r[1] != 0x00 {
            return Err(Error::Proto("socks5 udp: 认证失败"));
        }
    } else if b[1] != 0x00 {
        return Err(Error::Proto("socks5 udp: 认证方式不支持"));
    }
    // UDP ASSOCIATE 0.0.0.0:0
    let mut req = vec![0x05, 0x03, 0x00];
    encode_socks_addr(&DstAddr::ip([0, 0, 0, 0].into(), 0), &mut req);
    ctrl.write_all(&req).await?;
    let mut head = [0u8; 4];
    ctrl.read_exact(&mut head).await?;
    if head[1] != 0x00 {
        return Err(Error::ProtoMsg(format!(
            "socks5 udp: 关联失败 rep={}",
            head[1]
        )));
    }
    let skip = match head[3] {
        0x01 => 6,
        0x03 => {
            let mut l = [0u8; 1];
            ctrl.read_exact(&mut l).await?;
            l[0] as usize + 2
        }
        0x04 => 18,
        _ => return Err(Error::Proto("socks5 udp: atyp 非法")),
    };
    let mut rest = vec![0u8; skip];
    ctrl.read_exact(&mut rest).await?;
    // rest = [addr][port]（无 atyp）；重组为完整 socks 地址再解码
    let mut full = vec![head[3]];
    full.extend_from_slice(&rest);
    let mut bound = decode_socks_addr(&full).map(|(d, _)| d)?;
    if matches!(bound.host, vp_common::Host::Ip(ip) if ip.is_unspecified()) {
        bound.host = vp_common::Host::Domain(server.to_string());
    }
    let bind: std::net::SocketAddr = match &bound.host {
        vp_common::Host::Ip(ip) => std::net::SocketAddr::new(*ip, bound.port),
        vp_common::Host::Domain(d) => {
            // 域名：解析（回环场景直接使用）
            match d.parse() {
                Ok(ip) => std::net::SocketAddr::new(ip, bound.port),
                Err(_) => std::net::SocketAddr::new([127, 0, 0, 1].into(), bound.port),
            }
        }
    };
    let relay = vp_transport::create_udp_socket("0.0.0.0:0".parse().unwrap())?;
    relay.connect(bind).await?;
    Ok(Socks5PacketConn {
        _ctrl: ctrl,
        relay: Arc::new(relay),
        target,
        recv_buf: vp_common::get_udp_buf()
            .ok_or_else(|| vp_common::Error::Other("UDP buffer budget exhausted".into()))?,
    })
}

/// SOCKS5 UDP 直发句柄：帧编码无共享状态，NAT 命中时绕过 mpsc 队列
struct Socks5SendHandle {
    relay: Arc<UdpSocket>,
    target: DstAddr,
}

#[async_trait]
impl PacketSend for Socks5SendHandle {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        let mut dgram = vec![0x00, 0x00, 0x00]; // rsv rsv frag
        encode_socks_addr(&vp_core::effective_udp_dst(&self.target, pkt), &mut dgram);
        dgram.extend_from_slice(&pkt.data);
        self.relay.send(&dgram).await?;
        Ok(())
    }
}

#[async_trait]
impl PacketConn for Socks5PacketConn {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        let mut dgram = vec![0x00, 0x00, 0x00]; // rsv rsv frag
        encode_socks_addr(&vp_core::effective_udp_dst(&self.target, pkt), &mut dgram);
        dgram.extend_from_slice(&pkt.data);
        self.relay.send(&dgram).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<UdpPacket> {
        loop {
            let n = self.relay.recv(self.recv_buf.buf_mut()).await?;
            let buf = &self.recv_buf.buf()[..n];
            tracing::debug!("socks5 udp 出站收到 {n}B");
            if n < 4 || buf[2] != 0 {
                continue;
            }
            let Ok((src, used)) = decode_socks_addr(&buf[3..n]) else {
                continue;
            };
            return Ok(UdpPacket {
                src: std::net::SocketAddr::new(
                    match &src.host {
                        vp_common::Host::Ip(ip) => *ip,
                        vp_common::Host::Domain(_) => [0, 0, 0, 0].into(),
                    },
                    src.port,
                ),
                dst: self.relay.local_addr()?,
                data: buf[3 + used..n].to_vec().into(),
            });
        }
    }
    fn send_handle(&self) -> Option<std::sync::Arc<dyn PacketSend>> {
        Some(std::sync::Arc::new(Socks5SendHandle {
            relay: self.relay.clone(),
            target: self.target.clone(),
        }))
    }
}

// ---------------------------------------------------------------------------
// Shadowsocks UDP（传统 AEAD：每包独立 salt + 零 nonce；SIP022：会话头 + 时间戳）
// ---------------------------------------------------------------------------

use std::sync::atomic::{AtomicU64, Ordering};

const SS2022_HEADER_CLIENT: u8 = 0;
const SS2022_HEADER_SERVER: u8 = 1;
const SS2022_TIMESTAMP_WINDOW_SECS: u64 = 30;

pub(crate) fn unix_timestamp_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 编码客户端 UDP 数据报：兼容传统 AEAD UDP（SIP003）与 Shadowsocks 2022 UDP（SIP022）
pub(crate) fn ss_encode_client_udp_dgram(
    cipher: &vp_crypto::ss::Cipher,
    key: &[u8],
    session_id: [u8; 8],
    packet_id: u64,
    target: &DstAddr,
    pkt: &UdpPacket,
) -> Result<Vec<u8>> {
    let mut addr_payload = Vec::with_capacity(pkt.data.len() + 24);
    // 统一目标模型：会话目标是域名时下发域名，避免把 Fake-IP 发往远端
    encode_socks_addr(&vp_core::effective_udp_dst(target, pkt), &mut addr_payload);
    addr_payload.extend_from_slice(&pkt.data);

    if cipher.is_2022 {
        let mut body = Vec::with_capacity(11 + addr_payload.len());
        body.push(SS2022_HEADER_CLIENT);
        body.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
        body.extend_from_slice(&addr_payload);
        cipher.seal_udp_2022(key, session_id, packet_id, &body)
    } else {
        cipher.seal_udp_legacy(key, &addr_payload)
    }
}

/// 解码服务端返回的 UDP 数据报（传统 AEAD UDP 与 SIP022 UDP）
pub(crate) fn ss_decode_server_udp_dgram(
    cipher: &vp_crypto::ss::Cipher,
    key: &[u8],
    expected_client_sid: [u8; 8],
    raw: &[u8],
) -> Result<(DstAddr, Vec<u8>)> {
    if cipher.is_2022 {
        let (_remote_sid, _remote_pid, body) = cipher.open_udp_2022(key, raw)?;
        // [type 1][ts 8][client_session_id 8][padding_len 2][padding...][socks_addr][payload]
        if body.len() < 19 || body[0] != SS2022_HEADER_SERVER {
            return Err(Error::Proto("ss2022 udp: 响应头非法"));
        }
        let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
        if unix_timestamp_secs().abs_diff(ts) > SS2022_TIMESTAMP_WINDOW_SECS {
            return Err(Error::Proto("ss2022 udp: 响应时间戳超窗"));
        }
        if body[9..17] != expected_client_sid {
            return Err(Error::Proto("ss2022 udp: client_session_id 不匹配"));
        }
        let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
        let addr_start = 19 + pad_len;
        if body.len() < addr_start {
            return Err(Error::Proto("ss2022 udp: padding 越界"));
        }
        let (src, used) = decode_socks_addr(&body[addr_start..])?;
        Ok((src, body[addr_start + used..].to_vec()))
    } else {
        let plain = cipher.open_udp_legacy(key, raw)?;
        let (src, used) = decode_socks_addr(&plain)?;
        Ok((src, plain[used..].to_vec()))
    }
}

/// 解码客户端发来的 UDP 数据报（供 SsInbound 服务端复用）
pub(crate) fn ss_decode_client_udp_dgram(
    cipher: &vp_crypto::ss::Cipher,
    key: &[u8],
    raw: &[u8],
) -> Result<(Option<[u8; 8]>, DstAddr, Vec<u8>)> {
    if cipher.is_2022 {
        let (client_sid, _pid, body) = cipher.open_udp_2022(key, raw)?;
        // [type 0][ts 8][padding_len 2][padding...][socks_addr][payload]
        if body.len() < 11 || body[0] != SS2022_HEADER_CLIENT {
            return Err(Error::Proto("ss2022 udp: 请求头非法"));
        }
        let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
        if unix_timestamp_secs().abs_diff(ts) > SS2022_TIMESTAMP_WINDOW_SECS {
            return Err(Error::Proto("ss2022 udp: 请求时间戳超窗"));
        }
        let pad_len = u16::from_be_bytes([body[9], body[10]]) as usize;
        let addr_start = 11 + pad_len;
        if body.len() < addr_start {
            return Err(Error::Proto("ss2022 udp: padding 越界"));
        }
        let (dst, used) = decode_socks_addr(&body[addr_start..])?;
        Ok((Some(client_sid), dst, body[addr_start + used..].to_vec()))
    } else {
        let plain = cipher.open_udp_legacy(key, raw)?;
        let (dst, used) = decode_socks_addr(&plain)?;
        Ok((None, dst, plain[used..].to_vec()))
    }
}

/// 编码服务端回包的 UDP 数据报（供 SsInbound 服务端复用）
pub(crate) fn ss_encode_server_udp_dgram(
    cipher: &vp_crypto::ss::Cipher,
    key: &[u8],
    server_sid: [u8; 8],
    server_pid: u64,
    client_sid: [u8; 8],
    src_addr: &DstAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut addr_payload = Vec::with_capacity(payload.len() + 24);
    encode_socks_addr(src_addr, &mut addr_payload);
    addr_payload.extend_from_slice(payload);

    if cipher.is_2022 {
        let mut body = Vec::with_capacity(19 + addr_payload.len());
        body.push(SS2022_HEADER_SERVER);
        body.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        body.extend_from_slice(&client_sid);
        body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
        body.extend_from_slice(&addr_payload);
        cipher.seal_udp_2022(key, server_sid, server_pid, &body)
    } else {
        cipher.seal_udp_legacy(key, &addr_payload)
    }
}

/// SS UDP 直发句柄：NAT 命中时绕过 mpsc 队列，共享会话 ID 与单调 packet_id
struct SsSendHandle {
    sock: Arc<UdpSocket>,
    cipher: vp_crypto::ss::Cipher,
    key: Vec<u8>,
    server: std::net::SocketAddr,
    session_id: [u8; 8],
    packet_id: Arc<AtomicU64>,
    target: DstAddr,
}

#[async_trait]
impl PacketSend for SsSendHandle {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let dgram = ss_encode_client_udp_dgram(
            &self.cipher,
            &self.key,
            self.session_id,
            pid,
            &self.target,
            pkt,
        )?;
        self.sock.send_to(&dgram, self.server).await?;
        Ok(())
    }
}

pub struct SsUdpConn {
    sock: Arc<UdpSocket>,
    cipher: vp_crypto::ss::Cipher,
    key: Vec<u8>,
    server: std::net::SocketAddr,
    session_id: [u8; 8],
    packet_id: Arc<AtomicU64>,
    recv_state: Mutex<()>,
    /// 会话目标：域名目标时下发域名，避免把 Fake-IP 发往远端
    target: DstAddr,
    /// 会话级复用接收缓冲（#08）
    recv_buf: vp_common::UdpRecvBuf,
}

impl SsUdpConn {
    pub async fn bind(
        server_host: &str,
        server_port: u16,
        cipher: vp_crypto::ss::Cipher,
        key: Vec<u8>,
        target: DstAddr,
    ) -> Result<Self> {
        let server = vp_transport::resolve_node_addrs(server_host, server_port).await?[0];
        let bind_addr: std::net::SocketAddr = if server.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = vp_transport::create_udp_socket(bind_addr)?;
        let mut session_id = [0u8; 8];
        vp_common::rand_bytes(&mut session_id);
        Ok(SsUdpConn {
            sock: Arc::new(sock),
            cipher,
            key,
            server,
            session_id,
            packet_id: Arc::new(AtomicU64::new(0)),
            recv_state: Mutex::new(()),
            target,
            recv_buf: vp_common::get_udp_buf()
                .ok_or_else(|| vp_common::Error::Other("UDP buffer budget exhausted".into()))?,
        })
    }
}

#[async_trait]
impl PacketConn for SsUdpConn {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let dgram = ss_encode_client_udp_dgram(
            &self.cipher,
            &self.key,
            self.session_id,
            pid,
            &self.target,
            pkt,
        )?;
        self.sock.send_to(&dgram, self.server).await?;
        Ok(())
    }

    fn send_handle(&self) -> Option<std::sync::Arc<dyn PacketSend>> {
        Some(std::sync::Arc::new(SsSendHandle {
            sock: self.sock.clone(),
            cipher: self.cipher.clone(),
            key: self.key.clone(),
            server: self.server,
            session_id: self.session_id,
            packet_id: self.packet_id.clone(),
            target: self.target.clone(),
        }))
    }

    async fn recv(&mut self) -> Result<UdpPacket> {
        let _guard = self.recv_state.lock().await;
        loop {
            let (n, _) = self.sock.recv_from(self.recv_buf.buf_mut()).await?;
            let Ok((src, payload)) = ss_decode_server_udp_dgram(
                &self.cipher,
                &self.key,
                self.session_id,
                &self.recv_buf.buf()[..n],
            ) else {
                continue;
            };
            return Ok(UdpPacket {
                src: std::net::SocketAddr::new(
                    match &src.host {
                        vp_common::Host::Ip(ip) => *ip,
                        vp_common::Host::Domain(_) => [0, 0, 0, 0].into(),
                    },
                    src.port,
                ),
                dst: self.sock.local_addr()?,
                data: payload.into(),
            });
        }
    }
}
