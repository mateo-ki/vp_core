//! Snell 协议出+入站（v1 / v2 / v3 / v4，支持 HTTP 混淆与 UDP 转发）。
//!
//! 规范对标 Surge / Clash.Meta / mihomo：
//! - 版本：
//!   - v1: SHA256(psk) + AES-128-GCM / 12B nonce
//!   - v2: HKDF-SHA256(psk, salt, "snell") + ChaCha20-Poly1305 / 16B salt
//!   - v3: [0x03, 16B nonce] + HKDF-SHA256 + ChaCha20-Poly1305 ("snell-v3-client" / "snell-v3-server")
//!   - v4: [0x04, 16B nonce] + HKDF-SHA256 + ChaCha20-Poly1305 ("snell-v4-client" / "snell-v4-server")
//! - 分帧格式：标准 2B 加密长度 + 16B Tag，跟随内容密文 + 16B Tag
//! - 命令：0x00 PING，0x01 CONNECT (TCP)，0x02 UDP
//! - 混淆：obfs: http 伪装握手（自动识别并回复 101 Switching Protocols）

use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use vp_common::addr::{decode_socks_addr, encode_socks_addr};
use vp_common::{DstAddr, Error, Result};
use vp_core::inbound::InboundCtx;
use vp_core::session::Session;
use vp_core::stream::UdpPacket;
use vp_core::tunnel::{RelayHook, relay};
use vp_core::{Inbound, Outbound, PacketConn, ProxyStream};
use vp_crypto::ss::AeadChunkCodec;
use vp_dns::Resolver;
use vp_transport as transport;

use crate::direct::DirectOutbound;

pub const VERSION_1: u8 = 1;
pub const VERSION_2: u8 = 2;
pub const VERSION_3: u8 = 3;
pub const VERSION_4: u8 = 4;

/// 出站懒应答门状态：mihomo/sing 系服务端把应答（连同 salt）推迟到回程数据
/// 首次写出，握手同步等待会死锁 —— 解析延迟到流首读（sing clientConn.Read 语义）
enum ReplyGate {
    /// 等服务端 salt（v4 经 read_v4_server_salt；v1-3 直接从原始流收 16 字节）
    NeedSalt {
        acc: Vec<u8>,
        psk: String,
        version: u8,
        v4: bool,
    },
    /// salt 已就位，等应答状态字节 [0x00]/[0x02+code]
    NeedReply,
}

const GATE_REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);

pub const CMD_PING: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;

pub const RESP_SUCCESS: u8 = 0x00;
pub const RESP_ERROR: u8 = 0x01;

/// 官方 Snell KDF：argon2id（m=8KiB, t=3, p=1, 32B），截取 key_len
/// （对应 golang.org/x/crypto/argon2.IDKey(psk, salt, 3, 8, 1, 32)）
pub fn snell_kdf(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let mut out = vec![0u8; 32];
    let params = Params::new(8, 3, 1, Some(32)).expect("argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(psk, salt, &mut out)
        .expect("argon2 derive");
    out.truncate(key_len);
    out
}

/// v1-3 单方向 codec：salt 16B 前缀 + argon2 KDF + 加密长度分块
/// v1 = chacha20poly1305(key 32B)；v2/v3 = aes-128-gcm(key 16B)
fn snell_v13_codec(version: u8, psk: &str, salt: &[u8]) -> Result<AeadChunkCodec> {
    let (cipher, key_len) = if version == VERSION_1 {
        ("chacha20-ietf-poly1305", 32usize)
    } else {
        ("aes-128-gcm", 16usize)
    };
    let cipher = vp_crypto::ss::Cipher::parse(cipher)?;
    let key = snell_kdf(psk.as_bytes(), salt, key_len);
    AeadChunkCodec::new(&cipher, &key)
}

/// v4 单方向 codec：aes-128-gcm(key 16B)，帧格式由 SnellStream v4 路径处理
fn snell_v4_codec(psk: &str, salt: &[u8]) -> Result<AeadChunkCodec> {
    let cipher = vp_crypto::ss::Cipher::parse("aes-128-gcm")?;
    let key = snell_kdf(psk.as_bytes(), salt, 16);
    AeadChunkCodec::new(&cipher, &key)
}
/// v4 首帧探测：[E(7B 帧头)][padding][E(payload)]，None = 数据不足
fn snell_v4_try_first_frame(
    dec: &mut AeadChunkCodec,
    raw: &[u8],
) -> Option<Result<(Vec<u8>, usize)>> {
    let res = dec.open_raw_record(raw, 7)?;
    match res {
        Err(_) => Some(Err(Error::Proto("Snell v4 帧头解密失败"))),
        Ok((hdr, used1)) => {
            if hdr.len() < 7 || hdr[0] != 4 {
                return Some(Err(Error::Proto("Snell v4 帧头非法")));
            }
            let pad = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
            if len == 0 {
                return Some(Err(Error::Proto("Snell v4 意外零块")));
            }
            let need = used1 + pad + len + 16;
            if raw.len() < need {
                return None;
            }
            let mut payload_cipher = raw[used1 + pad..need].to_vec();
            for i in (0..pad.min(payload_cipher.len())).step_by(2) {
                payload_cipher[i] = raw[used1 + i];
            }
            match dec.open_raw_record(&payload_cipher, len) {
                Some(Ok((payload, _))) => Some(Ok((payload, need))),
                _ => Some(Err(Error::Proto("Snell v4 载荷解密失败"))),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Snell 加密流包装（双向 AEAD 分块）
// ---------------------------------------------------------------------------

pub struct SnellStream<S> {
    /// v4 读方向：帧头已解出（nonce 已消费）但载荷未到齐时挂起的 (pad, len)
    pending_hdr: Option<(usize, usize)>,
    /// 出站懒应答门（见 ReplyGate 说明），仅出站流会武装
    gate: Option<ReplyGate>,
    gate_started: std::time::Instant,
    inner: S,
    enc: AeadChunkCodec,
    /// v4 outbound：服务端 salt 读完前为 None
    dec: Option<AeadChunkCodec>,
    raw: BytesMut,
    pending: BytesMut,
    out: BytesMut,
    closed: bool,
    /// v4 官方帧模式（v1-3 为分块模式）
    v4: bool,
    enc_salt_written: bool,
    /// v4 首个数据帧 padding 长度（0x100..0x1FF）
    initial_pad: u16,
}

impl<S> vp_core::ProxyStream for SnellStream<S> where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static
{
}

impl<S> SnellStream<S> {
    pub fn new(
        inner: S,
        enc: AeadChunkCodec,
        dec: AeadChunkCodec,
        initial_out: Vec<u8>,
        initial_raw: BytesMut,
    ) -> Self {
        Self {
            pending_hdr: None,
            gate: None,
            gate_started: std::time::Instant::now(),
            inner,
            enc,
            dec: Some(dec),
            raw: initial_raw,
            pending: BytesMut::new(),
            out: BytesMut::from(&initial_out[..]),
            closed: false,
            v4: false,
            enc_salt_written: true,
            initial_pad: 0,
        }
    }

    /// v4 官方帧模式：写方向 salt 由 initial_out 自带（调用方拼好），
    /// 读方向 salt 若尚未消费则由调用方先行处理（dec 延迟注入）
    pub fn new_v4(
        inner: S,
        enc: AeadChunkCodec,
        initial_out: Vec<u8>,
        initial_raw: BytesMut,
        initial_pad: u16,
    ) -> Self {
        Self {
            pending_hdr: None,
            gate: None,
            gate_started: std::time::Instant::now(),
            inner,
            enc,
            dec: None,
            raw: initial_raw,
            pending: BytesMut::new(),
            out: BytesMut::from(&initial_out[..]),
            closed: false,
            v4: true,
            enc_salt_written: true,
            initial_pad,
        }
    }

    pub fn attach_dec(&mut self, dec: AeadChunkCodec) {
        self.dec = Some(dec);
    }

    /// 出站专用：武装懒应答门（握手写完请求后调用，salt/状态字节延迟到首读）
    pub(crate) fn arm_reply_gate(&mut self, v4: bool, psk: &str, version: u8) {
        self.gate = Some(ReplyGate::NeedSalt {
            acc: Vec::new(),
            psk: psk.to_string(),
            version,
            v4,
        });
    }

    /// v4 读方向：从内部缓冲消费服务端 salt16（dec 注入前，帧解析自然挂起）
    pub async fn read_v4_server_salt(&mut self) -> Result<Vec<u8>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use tokio::io::AsyncReadExt as _;
        while self.raw.len() < 16 {
            let mut tmp = [0u8; 1024];
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(Error::Proto("Snell v4 服务端 salt 中断"));
            }
            self.raw.extend_from_slice(&tmp[..n]);
        }
        let salt = self.raw[..16].to_vec();
        self.raw.advance(16);
        Ok(salt)
    }

    /// 官方 v4 帧：[可选 salt][E(7B 帧头)][padding][E(payload)]，偶数位互换
    /// `first_data` = 本方向首个含载荷帧（带 initial padding）
    fn seal_v4_frame(&mut self, payload: &[u8]) {
        if !self.enc_salt_written {
            // salt 由 initial_out 自带（构造时拼好），此处仅置位
            self.enc_salt_written = true;
        }
        let pad = if payload.is_empty() {
            0usize
        } else {
            self.initial_pad as usize
        };
        if pad > 0 {
            self.initial_pad = 0;
        }
        let mut hdr = [0u8; 7];
        hdr[0] = 4;
        hdr[3..5].copy_from_slice(&(pad as u16).to_be_bytes());
        hdr[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        self.enc.seal_raw_record(&hdr, &mut self.out);
        if payload.is_empty() {
            return;
        }
        let start = self.out.len();
        self.enc.seal_raw_record(payload, &mut self.out);
        if pad > 0 {
            // 随机 padding + 偶数位互换（mihomo swapPadding 语义）
            let mut padding = vec![0u8; pad];
            vp_common::rand_bytes(&mut padding);
            let mut seg = self.out.split_off(start);
            for i in (0..pad.min(seg.len())).step_by(2) {
                std::mem::swap(&mut padding[i], &mut seg[i]);
            }
            self.out.extend_from_slice(&padding);
            self.out.extend_from_slice(&seg);
        }
    }

    fn flush_out(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while !self.out.is_empty() {
            let mut inner = Pin::new(&mut self.inner);
            match inner.as_mut().poll_write(cx, &self.out) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "snell: 写入 0 字节",
                    )));
                }
                Poll::Ready(Ok(n)) => self.out.advance(n),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn try_progress(&mut self) {
        if self.v4 {
            self.try_progress_v4();
            return;
        }
        if let Some(dec) = self.dec.as_mut() {
            while let Some(res) = dec.try_open_chunk(&self.raw) {
                match res {
                    Ok((payload, used)) => {
                        self.raw.advance(used);
                        self.pending.extend_from_slice(&payload);
                    }
                    Err(_) => {
                        self.closed = true;
                        break;
                    }
                }
            }
        }
    }

    /// v4 官方帧解析：[E(7B 帧头)][padding][E(payload)]，padding 与载荷密文偶数位互换。
    /// 帧头解出后（nonce 已消费）若载荷未到齐，把 (pad, len) 存入 pending_hdr 挂起；
    /// 下次轮询直接按挂起值对齐，绝不重复解帧头（否则 nonce 错位必然解密失败）。
    fn try_progress_v4(&mut self) {
        let Some(dec) = self.dec.as_mut() else { return };
        loop {
            let (pad, len) = if let Some((pad, len)) = self.pending_hdr {
                let total = 23 + pad + len + 16;
                if self.raw.len() < total {
                    return;
                }
                self.pending_hdr = None;
                self.raw.advance(23);
                (pad, len)
            } else {
                let Some(res) = dec.open_raw_record(&self.raw, 7) else {
                    return;
                };
                match res {
                    Err(_) => {
                        self.closed = true;
                        return;
                    }
                    Ok((hdr, used)) => {
                        if hdr.len() < 7 || hdr[0] != 4 {
                            self.closed = true;
                            return;
                        }
                        let pad = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                        let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                        if len == 0 {
                            // 官方零块：半关闭信号
                            self.closed = true;
                            return;
                        }
                        let total = used + pad + len + 16;
                        if self.raw.len() < total {
                            self.pending_hdr = Some((pad, len));
                            return;
                        }
                        self.raw.advance(used);
                        (pad, len)
                    }
                }
            };
            let need = pad + len + 16;
            // 偶数位互换还原：载荷密文偶数位 ← 帧头后 padding 区原字节
            let mut payload_cipher = self.raw[pad..need].to_vec();
            for i in (0..pad.min(payload_cipher.len())).step_by(2) {
                payload_cipher[i] = self.raw[i];
            }
            self.raw.advance(need);
            match dec.open_raw_record(&payload_cipher, len) {
                Some(Ok((payload, _))) => self.pending.extend_from_slice(&payload),
                _ => {
                    self.closed = true;
                    return;
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SnellStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            // 懒应答门：首读时完成服务端 salt/状态字节解析
            if this.gate.is_some() {
                let mut g = this.gate.take().unwrap();
                let proceed = loop {
                    match &mut g {
                        ReplyGate::NeedSalt {
                            acc,
                            psk,
                            version,
                            v4,
                        } => {
                            if this.gate_started.elapsed() > GATE_REPLY_TIMEOUT {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "snell 应答超时",
                                )));
                            }
                            if *v4 {
                                enum SaltPoll {
                                    Pending,
                                    Salt(Vec<u8>),
                                    Failed(vp_common::Error),
                                }
                                let res = {
                                    let fut = this.read_v4_server_salt();
                                    tokio::pin!(fut);
                                    match fut.as_mut().poll(cx) {
                                        Poll::Pending => SaltPoll::Pending,
                                        Poll::Ready(Ok(salt)) => SaltPoll::Salt(salt),
                                        Poll::Ready(Err(e)) => SaltPoll::Failed(e),
                                    }
                                };
                                match res {
                                    SaltPoll::Pending => {
                                        this.gate = Some(g);
                                        return Poll::Pending;
                                    }
                                    SaltPoll::Salt(salt) => {
                                        let dec = snell_v4_codec(psk, &salt)?;
                                        this.dec = Some(dec);
                                    }
                                    SaltPoll::Failed(e) => {
                                        return Poll::Ready(Err(std::io::Error::other(format!(
                                            "snell 应答: {e}"
                                        ))));
                                    }
                                }
                            } else {
                                // v1-3：直接从原始流收 16 字节服务端 salt
                                while acc.len() < 16 {
                                    let mut tmp = [0u8; 1024];
                                    let mut rb = ReadBuf::new(&mut tmp);
                                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                                        Poll::Pending => {
                                            // Pending 必须带 gate 状态返回，否则状态丢失
                                            this.gate = Some(g);
                                            return Poll::Pending;
                                        }
                                        Poll::Ready(res) => {
                                            res?;
                                            let n = rb.filled().len();
                                            if n == 0 {
                                                return Poll::Ready(Err(std::io::Error::new(
                                                    std::io::ErrorKind::UnexpectedEof,
                                                    "snell 应答中断",
                                                )));
                                            }
                                            acc.extend_from_slice(rb.filled());
                                        }
                                    }
                                }
                                let dec = snell_v13_codec(*version, psk, &acc[..16])?;
                                this.dec = Some(dec);
                                // 一次读到的前缀可能超出 16 字节（salt+应答块同段到达），
                                // 溢出部分必须回灌 raw，否则应答块字节会被吞掉
                                this.raw.extend_from_slice(&acc[16..]);
                                acc.clear();
                            }
                            g = ReplyGate::NeedReply;
                        }
                        ReplyGate::NeedReply => {
                            if this.gate_started.elapsed() > GATE_REPLY_TIMEOUT {
                                return Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "snell 应答超时",
                                )));
                            }
                            // 等首块进 pending
                            this.try_progress();
                            if this.pending.is_empty() {
                                this.raw.reserve(16 * 1024);
                                let spare = this.raw.spare_capacity_mut();
                                let mut rb = ReadBuf::uninit(spare);
                                match Pin::new(&mut this.inner).poll_read(cx, &mut rb)? {
                                    Poll::Pending => {
                                        this.gate = Some(g);
                                        return Poll::Pending;
                                    }
                                    Poll::Ready(()) => {
                                        let n = rb.filled().len();
                                        if n == 0 {
                                            return Poll::Ready(Err(std::io::Error::new(
                                                std::io::ErrorKind::UnexpectedEof,
                                                "snell 应答中断",
                                            )));
                                        }
                                        unsafe { this.raw.advance_mut(n) };
                                    }
                                }
                                continue;
                            }
                            let status = this.pending[0];
                            if status == RESP_ERROR {
                                let code = if this.pending.len() > 1 {
                                    this.pending[1]
                                } else {
                                    0
                                };
                                return Poll::Ready(Err(std::io::Error::other(format!(
                                    "snell 远端连接失败 code={code}"
                                ))));
                            }
                            if status != RESP_SUCCESS {
                                return Poll::Ready(Err(std::io::Error::other(
                                    "snell 远端目标连接失败",
                                )));
                            }
                            this.pending.advance(1); // 剥离状态字节
                            break true;
                        }
                    }
                };
                let _ = proceed;
                this.gate = None;
            }
            if !this.pending.is_empty() {
                let n = this.pending.len().min(buf.remaining());
                buf.put_slice(&this.pending[..n]);
                this.pending.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            this.try_progress();
            if !this.pending.is_empty() {
                continue;
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            this.raw.reserve(16 * 1024);
            let spare = this.raw.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(spare);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let filled = rb.filled().len();
            if filled == 0 {
                this.closed = true;
                return Poll::Ready(Ok(()));
            }
            unsafe { this.raw.advance_mut(filled) };
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SnellStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.closed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "snell: 已关闭",
            )));
        }
        std::task::ready!(this.flush_out(cx))?;
        if this.v4 {
            for chunk in buf.chunks(0x3FFF) {
                this.seal_v4_frame(chunk);
            }
        } else {
            for chunk in buf.chunks(0x3FFF) {
                this.enc.seal_chunk_into_bytes(chunk, &mut this.out);
            }
        }
        std::task::ready!(this.flush_out(cx))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        std::task::ready!(this.flush_out(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.closed {
            if this.v4 {
                // 官方零块：7B 帧头 pad=0 len=0
                let hdr = [4u8, 0, 0, 0, 0, 0, 0];
                this.enc.seal_raw_record(&hdr, &mut this.out);
            } else {
                this.enc.seal_chunk_into_bytes(&[], &mut this.out);
            }
            this.closed = true;
        }
        let _ = this.flush_out(cx);
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// HTTP Obfs 辅助
// ---------------------------------------------------------------------------

async fn client_http_obfs<S: AsyncRead + AsyncWrite + Unpin>(io: &mut S, host: &str) -> Result<()> {
    let mut rnd = [0u8; 8];
    vp_common::rand_bytes(&mut rnd);
    let path: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let req = format!(
        "GET /{} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
        path, host, "dGhlIHNhbXBsZSBub25jZQ=="
    );
    io.write_all(req.as_bytes()).await?;

    let mut buf = [0u8; 1024];
    let mut filled = 0;
    while !buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
        if filled >= buf.len() {
            return Err(Error::Proto("Snell HTTP obfs 响应头过长"));
        }
        let n = io.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(Error::Proto("Snell HTTP obfs 握手被对端关闭"));
        }
        filled += n;
    }
    Ok(())
}

async fn server_http_obfs<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    initial_buf: &mut [u8],
    filled: &mut usize,
    crypto_start: &mut usize,
) -> Result<()> {
    // 检查是否以 "GET " 开头
    if *filled < 4 {
        let n = io.read(&mut initial_buf[*filled..4]).await?;
        *filled += n;
    }
    if *filled >= 4 && &initial_buf[..4] == b"GET " {
        // 读取直到 \r\n\r\n
        while !initial_buf[..*filled]
            .windows(4)
            .any(|wk| wk == b"\r\n\r\n")
        {
            if *filled >= initial_buf.len() {
                return Err(Error::Proto("Snell 服务端 HTTP obfs 头过长"));
            }
            let n = io.read(&mut initial_buf[*filled..]).await?;
            if n == 0 {
                return Err(Error::Proto("Snell 服务端 HTTP obfs 中断"));
            }
            *filled += n;
        }
        let mut hdr_end = 0usize;
        for i in 0..*filled {
            if initial_buf[i..].starts_with(b"\r\n\r\n") {
                hdr_end = i + 4;
                break;
            }
        }
        // 发送 101 Switching Protocols
        let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        io.write_all(resp).await?;
        // obfs 请求之后的字节属于 crypto 流（salt/帧可能已随读到达）
        *crypto_start = hdr_end;
    }
    Ok(())
}

// 出站 (SnellOutbound)
// ---------------------------------------------------------------------------

pub struct SnellOutbound {
    name: String,
    server: String,
    port: u16,
    psk: String,
    version: u8,
    obfs_mode: Option<String>,
    obfs_host: Option<String>,
    udp: bool,
}

impl SnellOutbound {
    pub fn new_named(name: &str, cfg: &vp_config::SnellCfg) -> Result<Self> {
        let (obfs_mode, obfs_host) = if let Some(ref o) = cfg.obfs_opts {
            (o.mode.clone(), o.host.clone())
        } else {
            (cfg.obfs.clone(), cfg.host.clone())
        };
        Ok(SnellOutbound {
            name: name.into(),
            server: cfg.server.clone(),
            port: cfg.port,
            psk: cfg.psk.clone(),
            version: cfg.version,
            obfs_mode,
            obfs_host,
            udp: cfg.udp,
        })
    }

    pub fn new(cfg: &vp_config::SnellCfg) -> Result<Self> {
        Self::new_named("snell", cfg)
    }

    async fn dial_and_handshake(&self, dst: &DstAddr, cmd: u8) -> Result<Box<dyn ProxyStream>> {
        let tcp = transport::dial(
            &self.server,
            self.port,
            &transport::TransportConfig::default(),
        )
        .await?;
        self.handshake_over(tcp, dst, cmd).await
    }

    async fn handshake_over(
        &self,
        mut tcp: Box<dyn ProxyStream>,
        dst: &DstAddr,
        cmd: u8,
    ) -> Result<Box<dyn ProxyStream>> {
        // 1. HTTP 混淆（若启用）
        if self.obfs_mode.as_deref() == Some("http") {
            let host = self.obfs_host.as_deref().unwrap_or(&self.server);
            client_http_obfs(&mut tcp, host).await?;
        }

        // 2. 官方请求头：[Version=1][cmd][clientID len=0][host_len][host][port 2B BE]
        //    cmd：v2 → CommandConnectV2(5)，其余 → CommandConnect(1)
        let host_str = dst.host.to_string();
        if host_str.len() > 255 {
            return Err(Error::Proto("Snell 目标主机名过长"));
        }
        let mut req_hdr = vec![0x01u8];
        req_hdr.push(if self.version == VERSION_2 { 0x05 } else { cmd });
        req_hdr.push(0x00);
        req_hdr.push(host_str.len() as u8);
        req_hdr.extend_from_slice(host_str.as_bytes());
        req_hdr.extend_from_slice(&dst.port.to_be_bytes());

        let mut c_salt = vec![0u8; 16];
        vp_common::rand_bytes(&mut c_salt);

        if self.version >= VERSION_4 {
            // v4：salt16 前缀 + 帧式请求头（首个数据帧带 initial padding）
            let enc = snell_v4_codec(&self.psk, &c_salt)?;
            let mut pad2 = [0u8; 2];
            vp_common::rand_bytes(&mut pad2);
            let initial_pad = 0x100 + (u16::from_be_bytes(pad2) % 0x100);
            let mut stream = SnellStream::new_v4(tcp, enc, c_salt, BytesMut::new(), initial_pad);
            use tokio::io::AsyncWriteExt as _;
            stream.write_all(&req_hdr).await?;

            // 响应延迟到流首读（sing 系服务端懒应答，握手同步等待会死锁）
            stream.arm_reply_gate(true, &self.psk, self.version);
            return Ok(Box::new(stream));
        }

        // v1-3：salt16 前缀 + argon2 KDF 分块
        let mut enc = snell_v13_codec(self.version, &self.psk, &c_salt)?;
        let mut init_bytes = BytesMut::from(&c_salt[..]);
        enc.seal_chunk_into_bytes(&req_hdr, &mut init_bytes);
        tcp.write_all(&init_bytes).await?;

        // 响应延迟到流首读（与 v4 分支同因：sing 系服务端懒应答）；
        // dec 先放占位 codec，门在读到服务端 salt 后换成真 codec
        let dummy_dec = snell_v13_codec(self.version, &self.psk, &[0u8; 16])?;
        let mut stream = SnellStream::new(tcp, enc, dummy_dec, Vec::new(), BytesMut::new());
        stream.arm_reply_gate(false, &self.psk, self.version);
        Ok(Box::new(stream))
    }
}

#[async_trait]
impl Outbound for SnellOutbound {
    fn name(&self) -> &str {
        &self.name
    }

    async fn connect_stream(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn ProxyStream>> {
        self.dial_and_handshake(dst, CMD_CONNECT).await
    }

    async fn connect_over(
        &self,
        _sess: &Session,
        dst: &DstAddr,
        underlying: Box<dyn ProxyStream>,
    ) -> Result<Box<dyn ProxyStream>> {
        self.handshake_over(underlying, dst, CMD_CONNECT).await
    }

    fn support_udp(&self) -> bool {
        self.udp
    }

    async fn connect_packet(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn PacketConn>> {
        if !self.udp {
            return Err(Error::Unsupported("此 snell 节点未启用 UDP".into()));
        }
        let stream = self.dial_and_handshake(dst, CMD_UDP).await?;
        let local_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        Ok(Box::new(SnellPacketConn {
            stream: tokio::sync::Mutex::new(stream),
            local_addr,
            target: dst.clone(),
            pending: Vec::new(),
        }))
    }

    fn remote_addr(&self) -> Option<(String, u16)> {
        Some((self.server.clone(), self.port))
    }
}

// ---------------------------------------------------------------------------
// Snell UDP 转发数据报连接
// ---------------------------------------------------------------------------

struct SnellPacketConn {
    stream: tokio::sync::Mutex<Box<dyn ProxyStream>>,
    local_addr: SocketAddr,
    target: DstAddr,
    /// 未读完的帧缓冲：recv 被取消重轮询时不丢半帧（#07 公平调度前提）
    pending: Vec<u8>,
}

#[async_trait]
impl PacketConn for SnellPacketConn {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        let mut msg = Vec::with_capacity(32 + pkt.data.len());
        // 统一目标模型：会话目标为域名时下发域名，避免把 Fake-IP 发往远端
        let dst = vp_core::effective_udp_dst(&self.target, pkt);
        encode_socks_addr(&dst, &mut msg);
        msg.extend_from_slice(&(pkt.data.len() as u16).to_be_bytes());
        msg.extend_from_slice(&pkt.data);
        let mut lock = self.stream.lock().await;
        lock.write_all(&msg).await?;
        lock.flush().await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<UdpPacket> {
        // 帧解析可中断：半帧留在 self.pending，下次 poll 继续（read 可取消不丢字节）
        loop {
            if let Some((src_dst, data, used)) = parse_snell_udp_reply(&self.pending)? {
                self.pending.drain(..used);
                let src_ip = match src_dst.host {
                    vp_common::addr::Host::Ip(ip) => ip,
                    _ => "127.0.0.1".parse().unwrap(),
                };
                return Ok(UdpPacket {
                    src: SocketAddr::new(src_ip, src_dst.port),
                    dst: self.local_addr,
                    data: Bytes::from(data),
                });
            }
            let mut lock = self.stream.lock().await;
            let mut tmp = [0u8; 4096];
            let n = tokio::io::AsyncReadExt::read(&mut **lock, &mut tmp).await?;
            if n == 0 {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Snell UDP 流已结束",
                )));
            }
            drop(lock);
            self.pending.extend_from_slice(&tmp[..n]);
        }
    }
}

/// 解析一帧 Snell UDP 回包：`ADDR + LEN(2) + 载荷`；数据不足返回 Ok(None)
fn parse_snell_udp_reply(buf: &[u8]) -> Result<Option<(DstAddr, Vec<u8>, usize)>> {
    if buf.is_empty() {
        return Ok(None);
    }
    let addr_len = match buf[0] {
        0x01 => 1 + 4 + 2,
        0x04 => 1 + 16 + 2,
        0x03 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            2 + buf[1] as usize + 2
        }
        _ => return Err(Error::Proto("Snell UDP 非法地址类型")),
    };
    if buf.len() < addr_len + 2 {
        return Ok(None);
    }
    let (src_dst, _) = decode_socks_addr(&buf[..addr_len])?;
    let len = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]) as usize;
    let total = addr_len + 2 + len;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((src_dst, buf[addr_len + 2..total].to_vec(), total)))
}

// ---------------------------------------------------------------------------
// 入站 (SnellInbound)
// ---------------------------------------------------------------------------

pub struct SnellInbound {
    bind: String,
    port: u16,
    tag: Arc<str>,
    psks: Vec<String>,
    version: u8,
    direct: Arc<DirectOutbound>,
}

impl SnellInbound {
    pub fn new(bind: &str, port: u16, tag: &str, psks: &[String], version: u8) -> Result<Self> {
        Ok(SnellInbound {
            bind: bind.to_string(),
            port,
            tag: tag.into(),
            psks: psks.to_vec(),
            version,
            direct: Arc::new(DirectOutbound::new(Arc::new(Resolver::system()), false)),
        })
    }

    async fn serve(
        self: &Arc<Self>,
        mut stream: tokio::net::TcpStream,
        src: std::net::SocketAddr,
        ctx: &InboundCtx,
    ) -> Result<()> {
        let mut peek_buf = [0u8; 2048];
        let mut filled = 0;

        // 1. 处理可能的 HTTP Obfs 前导（crypto_start：obfs 请求之后 crypto 流的起始偏移）
        let mut crypto_start = 0usize;
        server_http_obfs(&mut stream, &mut peek_buf, &mut filled, &mut crypto_start).await?;

        // 2. 官方线格式：读客户端方向 salt16（无版本字节前缀）
        //    obfs/首读可能已吃掉 salt 前缀字节，先回填；salt 之后的帧字节进 raw
        let mut c_salt = vec![0u8; 16];
        let mut raw = BytesMut::with_capacity(8192);
        if filled > crypto_start {
            let avail = filled - crypto_start;
            let take = avail.min(16);
            c_salt[..take].copy_from_slice(&peek_buf[crypto_start..crypto_start + take]);
            if take < 16 {
                stream.read_exact(&mut c_salt[take..]).await?;
            }
            if avail > 16 {
                raw.extend_from_slice(&peek_buf[crypto_start + 16..filled]);
            }
        } else {
            stream.read_exact(&mut c_salt).await?;
        }

        // 3. 版本自适应 + 多密码探测鉴权（v4 = 帧式，v1-3 = 分块式，两种都试）；
        //    raw 保持完整，鉴权通过后用全新 codec 从头消费（nonce 状态一致）
        let mut matched: Option<(String, bool)> = None; // (psk, is_v4)
        loop {
            let mut need_more = false;
            for psk in &self.psks {
                let mut matched_v4 = None;
                // 先试 v4 帧式
                if let Ok(mut dec) = snell_v4_codec(psk, &c_salt) {
                    match snell_v4_try_first_frame(&mut dec, &raw) {
                        Some(Ok(_)) => matched_v4 = Some(true),
                        Some(Err(_)) => {}
                        None => need_more = true,
                    }
                }
                // 再试 v1-3 分块式
                if matched_v4.is_none() {
                    if let Ok(mut dec) = snell_v13_codec(self.version, psk, &c_salt) {
                        match dec.try_open_chunk(&raw) {
                            Some(Ok(_)) => matched_v4 = Some(false),
                            Some(Err(_)) => {}
                            None => need_more = true,
                        }
                    }
                }
                if let Some(v4) = matched_v4 {
                    matched = Some((psk.clone(), v4));
                    break;
                }
            }
            if matched.is_some() || !need_more {
                break;
            }
            let mut tmp = [0u8; 1024];
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(Error::Proto("Snell 请求数据中断"));
            }
            raw.extend_from_slice(&tmp[..n]);
        }

        eprintln!(
            "[snell-sdbg] raw前40字节: {:02x?}",
            &raw[..raw.len().min(40)]
        );
        let (psk, is_v4) = matched.ok_or(Error::Proto("Snell 鉴权失败：密码错误或未匹配"))?;

        // 4. 重建读 codec 并解析首块（nonce 从 0 开始，raw 未被消费）
        let mut dec = if is_v4 {
            snell_v4_codec(&psk, &c_salt)?
        } else {
            snell_v13_codec(self.version, &psk, &c_salt)?
        };
        let req_data = if is_v4 {
            let Some(Ok((payload, used))) = snell_v4_try_first_frame(&mut dec, &raw) else {
                return Err(Error::Proto("Snell v4 首帧解析失败"));
            };
            raw.advance(used);
            payload
        } else {
            let (payload, used) = dec
                .try_open_chunk(&raw)
                .ok_or(Error::Proto("Snell 首块不完整"))??;
            raw.advance(used);
            payload
        };

        if req_data.is_empty() {
            return Err(Error::Proto("Snell 请求数据为空"));
        }

        // 5. 官方请求头：[Version=1][cmd][clientID len][host_len][host][port 2B BE]
        if req_data[0] != 0x01 {
            return Err(Error::Proto("Snell 请求头版本非法"));
        }
        let cmd = req_data[1];
        let cid_len = req_data[2] as usize;
        let p = 3 + cid_len;
        if req_data.len() < p + 2 {
            return Err(Error::Proto("Snell 请求头过短"));
        }
        let host_len = req_data[p] as usize;
        if req_data.len() < p + 1 + host_len + 2 {
            return Err(Error::Proto("Snell 请求地址不完整"));
        }
        let host = String::from_utf8_lossy(&req_data[p + 1..p + 1 + host_len]).to_string();
        let port = u16::from_be_bytes([req_data[p + 1 + host_len], req_data[p + 2 + host_len]]);
        let dst = DstAddr::new(host, port);

        // 6. 服务端写方向：独立 salt16 + 应答（写 codec 状态延续给流）
        let mut s_salt = vec![0u8; 16];
        vp_common::rand_bytes(&mut s_salt);
        let mut wenc = if is_v4 {
            snell_v4_codec(&psk, &s_salt)?
        } else {
            snell_v13_codec(self.version, &psk, &s_salt)?
        };
        let mut init_out = BytesMut::from(&s_salt[..]);
        let seal_reply = |wenc: &mut AeadChunkCodec, out: &mut BytesMut, ok: bool| {
            if is_v4 {
                let hdr = [4u8, 0, 0, 0, 0, 0, 1];
                wenc.seal_raw_record(&hdr, out);
                wenc.seal_raw_record(&[if ok { RESP_SUCCESS } else { RESP_ERROR }], out);
            } else {
                // 官方应答仅 1 字节命令（0x00 隧道 / 0x02 错误+code），
                // 多余字节会泄漏进用户数据流
                let chunk = wenc.seal_chunk(&[if ok { RESP_SUCCESS } else { RESP_ERROR }]);
                out.extend_from_slice(&chunk);
            }
        };

        match cmd {
            0x01 | 0x05 => {
                let sess = Session::new_tcp(self.tag.clone(), Some(src), dst.clone());
                let remote = match self.direct.connect_stream(&sess, &dst).await {
                    Ok(r) => r,
                    Err(e) => {
                        seal_reply(&mut wenc, &mut init_out, false);
                        let _ = stream.write_all(&init_out).await;
                        return Err(e);
                    }
                };
                seal_reply(&mut wenc, &mut init_out, true);
                stream.write_all(&init_out).await?;

                let meta = vp_core::conn_table::ConnMeta {
                    id: sess.id,
                    inbound: self.tag.clone(),
                    network: "tcp",
                    host: dst.host.to_string(),
                    dst_port: dst.port,
                    src: Some(src.to_string()),
                    process: None,
                    user: None,
                    rule: None,
                    chain: Some("snell-server".into()),
                    start: vp_common::now_millis(),
                };
                let hook = RelayHook {
                    table: Some(ctx.conns.clone()),
                    meta: Some(meta),
                    stats: Some(ctx.stats.clone()),
                    ..Default::default()
                };

                let client_stream = if is_v4 {
                    let mut s = SnellStream::new_v4(stream, wenc, Vec::new(), raw, 0);
                    s.attach_dec(dec);
                    s
                } else {
                    SnellStream::new(stream, wenc, dec, Vec::new(), raw)
                };
                tokio::spawn(async move {
                    let _ = relay(Box::new(client_stream), remote, hook).await;
                });
                Ok(())
            }
            0x00 => {
                // PING
                seal_reply(&mut wenc, &mut init_out, true);
                stream.write_all(&init_out).await?;
                Ok(())
            }
            _ => Err(Error::Proto("未知 Snell 命令")),
        }
    }
}

#[async_trait]
impl Inbound for SnellInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(self: Arc<Self>, ctx: InboundCtx) -> Result<u16> {
        use std::net::ToSocketAddrs;
        let addr = match (self.bind.as_str(), self.port).to_socket_addrs() {
            Ok(mut it) => it.next().ok_or_else(|| {
                Error::Config(format!("无法解析绑定地址 {}:{}", self.bind, self.port))
            })?,
            Err(e) => {
                return Err(Error::Config(format!(
                    "无法解析绑定地址 {}:{}: {e}",
                    self.bind, self.port
                )));
            }
        };
        let listener = vp_transport::bind_tcp_listener(addr)?;
        let bound = listener.local_addr()?.port();
        let this = self.clone();

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, src)) => {
                        vp_transport::tune(&stream);
                        let this = this.clone();
                        let ctx = ctx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = this.serve(stream, src, &ctx).await {
                                tracing::debug!("snell 入站会话结束: {e}");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!("snell 入站 accept 失败: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });

        Ok(bound)
    }
}

// ---------------------------------------------------------------------------
// 单元与自环测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snell_v4_loopback_and_large_payload() {
        test_snell_loopback(VERSION_4, false).await;
    }

    #[tokio::test]
    async fn snell_v3_loopback() {
        test_snell_loopback(VERSION_3, false).await;
    }

    #[tokio::test]
    async fn snell_v2_loopback() {
        test_snell_loopback(VERSION_2, false).await;
    }

    #[tokio::test]
    async fn snell_v1_loopback() {
        test_snell_loopback(VERSION_1, false).await;
    }

    #[tokio::test]
    async fn snell_http_obfs_loopback() {
        test_snell_loopback(VERSION_4, true).await;
    }

    #[tokio::test]
    async fn snell_auth_failure_rejected() {
        let inb = Arc::new(
            SnellInbound::new("127.0.0.1", 0, "sn-in", &["correct-psk".into()], VERSION_4).unwrap(),
        );
        let ctx = InboundCtx {
            router: Arc::new(crate::test_support::NoopRouter()),
            stats: Arc::new(vp_common::Stats::default()),
            conns: Arc::new(vp_core::ConnTable::new()),
        };
        let port = inb.start(ctx).await.unwrap();

        // 客户端提供错误密码
        let out = SnellOutbound::new(&vp_config::SnellCfg {
            server: "127.0.0.1".into(),
            port,
            psk: "WRONG-psk".into(),
            version: VERSION_4,
            obfs: None,
            host: None,
            obfs_opts: None,
            udp: false,
        })
        .unwrap();

        let dst = DstAddr::new("127.0.0.1", 80);
        let sess = Session::new_tcp("t".into(), None, dst.clone());
        // 懒应答语义：错误 PSK 下服务端探测失败直接断开，拒绝在读首读时暴露
        let res = out.connect_stream(&sess, &dst).await;
        match res {
            Err(_) => {}
            Ok(mut s) => {
                use tokio::io::AsyncReadExt as _;
                let mut probe = [0u8; 1];
                let read_err = s.read_exact(&mut probe).await.is_err();
                assert!(read_err, "错误 PSK 必须在首读被拒绝");
            }
        }
    }

    async fn test_snell_loopback(version: u8, http_obfs: bool) {
        // 1. 启动 Echo 目标服务器
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = echo.accept().await.unwrap();
            let mut b = [0u8; 8192];
            loop {
                let n = s.read(&mut b).await.unwrap();
                if n == 0 {
                    break;
                }
                s.write_all(&b[..n]).await.unwrap();
            }
        });

        // 2. 启动 Snell 服务端
        let psk = "vpcore-secret-psk-123456";
        let inb =
            Arc::new(SnellInbound::new("127.0.0.1", 0, "sn-in", &[psk.into()], version).unwrap());
        let ctx = InboundCtx {
            router: Arc::new(crate::test_support::NoopRouter()),
            stats: Arc::new(vp_common::Stats::default()),
            conns: Arc::new(vp_core::ConnTable::new()),
        };
        let port = inb.start(ctx).await.unwrap();

        // 3. 构建 Snell 客户端
        let out = SnellOutbound::new(&vp_config::SnellCfg {
            server: "127.0.0.1".into(),
            port,
            psk: psk.into(),
            version,
            obfs: if http_obfs { Some("http".into()) } else { None },
            host: if http_obfs {
                Some("www.bing.com".into())
            } else {
                None
            },
            obfs_opts: None,
            udp: false,
        })
        .unwrap();

        let dst = DstAddr::new("127.0.0.1", echo_addr.port());
        let sess = Session::new_tcp("t".into(), None, dst.clone());
        let mut s = out.connect_stream(&sess, &dst).await.unwrap();

        // 4. 首包测试
        s.write_all(b"hello-snell-world").await.unwrap();
        let mut resp = [0u8; 17];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"hello-snell-world");

        // 5. 大流量吞吐测试（64 KB 分块往返）
        let big_data = vec![0xa5u8; 64 * 1024];
        let mut recv_big = vec![0u8; big_data.len()];
        let (mut rh, mut wh) = tokio::io::split(s);
        let write_fut = async move {
            wh.write_all(&big_data).await.unwrap();
        };
        let read_fut = async {
            rh.read_exact(&mut recv_big).await.unwrap();
        };
        tokio::join!(write_fut, read_fut);
        assert_eq!(recv_big, vec![0xa5u8; 64 * 1024]);
    }

    /// #07 前提：recv 被取消重轮询时半帧不丢（公平调度会反复取消/重试 recv）
    #[test]
    fn snell_udp_reply_parser_handles_partial_frames() {
        // DOMAIN 形式：atyp=0x03, len, host, port, len(2), payload
        let mut frame = vec![0x03, 7];
        frame.extend_from_slice(b"abc.com");
        frame.extend_from_slice(&53u16.to_be_bytes());
        frame.extend_from_slice(&5u16.to_be_bytes());
        frame.extend_from_slice(b"hello");
        // 逐字节喂：只要还不完整就返回 None，不报错也不丢数据
        for cut in 0..frame.len() {
            assert!(
                parse_snell_udp_reply(&frame[..cut]).unwrap().is_none(),
                "前 {cut} 字节不应解析出完整帧"
            );
        }
        let (dst, data, used) = parse_snell_udp_reply(&frame).unwrap().unwrap();
        assert_eq!(dst.host.to_string(), "abc.com");
        assert_eq!(dst.port, 53);
        assert_eq!(data, b"hello");
        assert_eq!(used, frame.len());
        // 尾随下一帧时只消费第一帧
        let mut two = frame.clone();
        two.extend_from_slice(&frame);
        let (_, data2, used2) = parse_snell_udp_reply(&two).unwrap().unwrap();
        assert_eq!(data2, b"hello");
        assert_eq!(used2, frame.len());
    }
}
