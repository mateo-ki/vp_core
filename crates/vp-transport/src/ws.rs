//! WebSocket 传输（RFC 6455）：客户端/服务端握手 + 帧编解码流。

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use base64::Engine;
use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use vp_common::{Error, Result};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME: usize = 4 * 1024 * 1024;
const MAX_HEADER_BUF: usize = 8192;
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
const EARLY_DATA_MAX_CAP: usize = 4096;
const EARLY_WRITE_WAIT: Duration = Duration::from_millis(30);

#[derive(Debug, Clone, Default)]
pub struct WsConfig {
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub v2ray_http_upgrade: bool,
}

/// 解析 `path` 尾部的 `?ed=<N>` / `&ed=<N>`（Early Data 阈值），返回 `(去除 ed 参数后的请求路径, max_ed)`。
pub(crate) fn parse_ws_early_data_path(raw_path: &str) -> (String, usize) {
    let path = if raw_path.is_empty() { "/" } else { raw_path };
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_string(), 0);
    };
    let mut kept_params = Vec::new();
    let mut max_ed = 0usize;
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        if let Some((k, v)) = part.split_once('=') {
            if k.eq_ignore_ascii_case("ed") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    max_ed = n.min(EARLY_DATA_MAX_CAP);
                }
                continue;
            }
        }
        kept_params.push(part);
    }
    let base = if base.is_empty() { "/" } else { base };
    let clean = if kept_params.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept_params.join("&"))
    };
    (clean, max_ed)
}

fn build_ws_upgrade_request(
    host: &str,
    path: &str,
    headers: &[(String, String)],
    key: &str,
    v2ray_http_upgrade: bool,
    early_data: Option<&[u8]>,
) -> String {
    let host_header = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| host.to_string());
    let mut req = if v2ray_http_upgrade {
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        )
    } else {
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        )
    };
    if let Some(ed) = early_data.filter(|b| !b.is_empty()) {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ed);
        req.push_str(&format!("Sec-WebSocket-Protocol: {encoded}\r\n"));
    }
    let mut has_ua = false;
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("host") {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !has_ua {
        req.push_str("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36\r\n");
    }
    req.push_str("\r\n");
    req
}

/// 客户端握手（支持 RFC 6455 WebSocket、`?ed=<N>` Sec-WebSocket-Protocol Early-Data 及 v2ray-http-upgrade 裸流升级）
pub async fn ws_handshake_client<S>(mut io: S, host: &str, cfg: &WsConfig) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut key_bytes = [0u8; 16];
    vp_common::rand_bytes(&mut key_bytes);
    let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let (clean_path, max_ed) = parse_ws_early_data_path(&cfg.path);

    if !cfg.v2ray_http_upgrade && max_ed > 0 {
        let mut stream = WsStream::new(io, true);
        stream.handshake = WsHandshakeState::PendingEarly {
            host: host.to_string(),
            clean_path,
            headers: cfg.headers.clone(),
            key,
            max_ed,
            fallback_timer: Box::pin(tokio::time::sleep(EARLY_WRITE_WAIT)),
        };
        tracing::debug!(max_ed, "ws: 启用 Early-Data 惰性 101 握手");
        return Ok(stream);
    }

    let path = if cfg.v2ray_http_upgrade {
        if cfg.path.is_empty() { "/" } else { &cfg.path }
    } else {
        clean_path.as_str()
    };
    let req =
        build_ws_upgrade_request(host, path, &cfg.headers, &key, cfg.v2ray_http_upgrade, None);
    tokio::time::timeout(WS_HANDSHAKE_TIMEOUT, async {
        io.write_all(req.as_bytes()).await?;
        io.flush().await?;

        let mut buf = Vec::with_capacity(1024);
        let mut byte = [0u8; 1];
        loop {
            let n = io.read(&mut byte).await?;
            if n == 0 {
                return Err(Error::Proto("ws: 握手响应中断"));
            }
            buf.push(byte[0]);
            if buf.len() > MAX_HEADER_BUF {
                return Err(Error::Proto("ws: 响应头过长"));
            }
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf);
        let status_line = head.lines().next().unwrap_or_default();
        if !status_line.contains("101") {
            return Err(Error::ProtoMsg(format!("ws: 握手失败 {status_line}")));
        }
        Ok(())
    })
    .await
    .map_err(|_| Error::Io(io::Error::new(io::ErrorKind::TimedOut, "ws: 握手超时 (8s)")))??;

    tracing::debug!(
        "ws: 客户端握手完成（101, http_upgrade={}）",
        cfg.v2ray_http_upgrade
    );
    let mut stream = WsStream::new(io, true);
    stream.v2ray_http_upgrade = cfg.v2ray_http_upgrade;
    Ok(stream)
}

/// 服务端握手（协议服务端/自测用）
pub async fn ws_handshake_server<S>(mut io: S) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let buf = read_until_header_end(&mut io).await?;
    let head = String::from_utf8_lossy(&buf);
    let head_lower = head.to_ascii_lowercase();
    if !head_lower.contains("upgrade: websocket") {
        return Err(Error::Proto("ws: 非 websocket 升级请求"));
    }
    let key = extract_header_case_insensitive(&head, "sec-websocket-key")
        .ok_or(Error::Proto("ws: 缺少 Sec-WebSocket-Key"))?;
    let accept = compute_ws_accept(&key);
    io.write_all(
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        .as_bytes(),
    )
    .await?;
    Ok(WsStream::new(io, false))
}

/// 计算标准 RFC 6455 Sec-WebSocket-Accept 应答值
pub fn compute_ws_accept(key: &str) -> String {
    let mut hasher = sha1::Sha1::new();
    use sha1::Digest;
    hasher.update(key.trim().as_bytes());
    hasher.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// 101 已发送后的服务端流：直接进入帧模式
pub async fn ws_handshake_after_101<S>(io: S) -> Result<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    Ok(WsStream::new(io, false))
}

async fn read_until_header_end<S: AsyncRead + Unpin>(io: &mut S) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = io.read(&mut byte).await?;
        if n == 0 {
            return Err(Error::Proto("ws: 对端中断"));
        }
        buf.push(byte[0]);
        if buf.len() > MAX_HEADER_BUF {
            return Err(Error::Proto("ws: 头过长"));
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

fn extract_header_case_insensitive(head: &str, name: &str) -> Option<String> {
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 帧流
// ---------------------------------------------------------------------------

enum ReadState {
    Header,
    Data { remaining: usize },
}

enum WsHandshakeState {
    Established,
    PendingEarly {
        host: String,
        clean_path: String,
        headers: Vec<(String, String)>,
        key: String,
        max_ed: usize,
        fallback_timer: Pin<Box<tokio::time::Sleep>>,
    },
    Writing {
        req: BytesMut,
        deadline: Pin<Box<tokio::time::Sleep>>,
    },
    Reading {
        head: Vec<u8>,
        deadline: Pin<Box<tokio::time::Sleep>>,
    },
}

pub struct WsStream<S> {
    inner: S,
    is_client: bool,
    v2ray_http_upgrade: bool,
    handshake: WsHandshakeState,
    handshake_read_waker: Option<Waker>,
    handshake_write_waker: Option<Waker>,
    write_waker: Option<Waker>,
    raw: BytesMut,
    pending: BytesMut,
    state: ReadState,
    mask_key: [u8; 4],
    mask_offset: usize,
    opcode: u8,
    write_opcode: u8,
    ping_payload: Vec<u8>,
    deferred_pong: Option<Vec<u8>>,
    pong_unsent: bool,
    write_out: BytesMut,
    read_closed: bool,
    write_closed: bool,
}

impl<S> vp_core::ProxyStream for WsStream<S> where S: AsyncRead + AsyncWrite + Unpin + Send + 'static
{}

impl<S> WsStream<S> {
    pub fn new(inner: S, is_client: bool) -> Self {
        WsStream {
            inner,
            is_client,
            v2ray_http_upgrade: false,
            handshake: WsHandshakeState::Established,
            handshake_read_waker: None,
            handshake_write_waker: None,
            write_waker: None,
            raw: BytesMut::with_capacity(16 * 1024),
            pending: BytesMut::with_capacity(16 * 1024),
            state: ReadState::Header,
            mask_key: [0; 4],
            mask_offset: 0,
            opcode: 0,
            write_opcode: 0x2,
            ping_payload: Vec::new(),
            deferred_pong: None,
            pong_unsent: false,
            write_out: BytesMut::new(),
            read_closed: false,
            write_closed: false,
        }
    }

    fn wake_handshake_counterpart(&mut self, is_write_side: bool) {
        if is_write_side {
            if let Some(w) = self.handshake_read_waker.take() {
                w.wake();
            }
        } else if let Some(w) = self.handshake_write_waker.take() {
            w.wake();
        }
    }

    /// 触发早期握手构建（仅在 `PendingEarly` 下生效），返回本次消费的早数据字节数。
    fn start_early_handshake(&mut self, early_payload: &[u8]) -> usize {
        let old = std::mem::replace(&mut self.handshake, WsHandshakeState::Established);
        let WsHandshakeState::PendingEarly {
            host,
            clean_path,
            headers,
            key,
            max_ed,
            ..
        } = old
        else {
            self.handshake = old;
            return 0;
        };
        let take = early_payload.len().min(max_ed);
        let ed_slice = (take > 0).then_some(&early_payload[..take]);
        let req = build_ws_upgrade_request(&host, &clean_path, &headers, &key, false, ed_slice);
        self.handshake = WsHandshakeState::Writing {
            req: BytesMut::from(req.as_bytes()),
            deadline: Box::pin(tokio::time::sleep(WS_HANDSHAKE_TIMEOUT)),
        };
        if let Some(w) = self.handshake_read_waker.take() {
            w.wake();
        }
        take
    }

    /// 设置发送帧的操作码（0x1 = 文本帧，0x2 = 二进制帧；默认为 0x2）
    pub fn set_write_opcode(&mut self, opcode: u8) {
        self.write_opcode = opcode;
    }

    /// 编码一个完整二进制/控制帧（fin=1）并追加到写缓冲尾部
    fn encode_frame(&mut self, buf: &[u8], opcode: u8) {
        let mut header = [0u8; 10];
        let mut hlen = 2;
        header[0] = 0x80 | opcode;
        let mask_bit = if self.is_client { 0x80 } else { 0 };
        if buf.len() < 126 {
            header[1] = mask_bit | buf.len() as u8;
        } else if buf.len() <= 0xFFFF {
            header[1] = mask_bit | 126;
            header[2..4].copy_from_slice(&(buf.len() as u16).to_be_bytes());
            hlen = 4;
        } else {
            header[1] = mask_bit | 127;
            header[2..10].copy_from_slice(&(buf.len() as u64).to_be_bytes());
            hlen = 10;
        }
        self.write_out.extend_from_slice(&header[..hlen]);
        if self.is_client {
            let mut key = [0u8; 4];
            vp_common::rand_bytes(&mut key);
            self.write_out.extend_from_slice(&key);
            let masked: Vec<u8> = buf
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % 4])
                .collect();
            self.write_out.extend_from_slice(&masked);
        } else {
            self.write_out.extend_from_slice(buf);
        }
    }
}

impl<S: AsyncRead + Unpin> WsStream<S> {
    /// 从 raw 解析并消费数据；返回是否有新数据进入 pending
    fn try_progress(&mut self) -> bool {
        loop {
            match &mut self.state {
                ReadState::Header => {
                    let Some((_fin, opcode, masked, len, header_len)) = parse_header(&self.raw)
                    else {
                        return false;
                    };
                    if len > MAX_FRAME {
                        self.read_closed = true;
                        return false;
                    }
                    if masked {
                        if self.raw.len() < header_len + 4 {
                            return false;
                        }
                        self.mask_key
                            .copy_from_slice(&self.raw[header_len..header_len + 4]);
                        self.raw.advance(header_len + 4);
                    } else {
                        self.mask_key = [0; 4];
                        self.raw.advance(header_len);
                    }
                    self.mask_offset = 0;
                    match opcode {
                        0x8 => {
                            self.read_closed = true;
                            return false;
                        }
                        0x9 => {
                            self.ping_payload.clear();
                            self.opcode = 0x9;
                            self.state = ReadState::Data { remaining: len };
                        }
                        op => {
                            self.opcode = op;
                            self.state = ReadState::Data { remaining: len };
                        }
                    }
                }
                ReadState::Data { remaining } => {
                    if self.raw.is_empty() && *remaining > 0 {
                        return false;
                    }
                    let take = (*remaining).min(self.raw.len());
                    let mut chunk = self.raw.split_to(take);
                    if self.mask_key != [0; 4] {
                        for (i, b) in chunk.iter_mut().enumerate() {
                            *b ^= self.mask_key[(self.mask_offset + i) % 4];
                        }
                    }
                    self.mask_offset += take;
                    *remaining -= take;
                    // RFC 6455: 0x0 (分片延续), 0x1 (文本), 0x2 (二进制) 均为应用数据载荷
                    let data_frame = matches!(self.opcode, 0x0..=0x2);
                    if data_frame {
                        self.pending.extend_from_slice(&chunk);
                    } else if self.opcode == 0x9 && !chunk.is_empty() {
                        // RFC 6455 §5.5.3: Pong 必须原样回传 Ping 载荷（控制帧载荷上限 125 字节）
                        let cap = 125usize.saturating_sub(self.ping_payload.len());
                        if cap > 0 {
                            self.ping_payload
                                .extend_from_slice(&chunk[..chunk.len().min(cap)]);
                        }
                    }
                    if *remaining == 0 {
                        if self.opcode == 0x9 {
                            let payload = std::mem::take(&mut self.ping_payload);
                            if self.write_out.len() < 64 * 1024 {
                                self.encode_frame(&payload, 0xA);
                            } else {
                                // 写背压期合并保留最新 Ping，避免 Ping 洪水撑爆缓冲
                                self.deferred_pong = Some(payload);
                            }
                            self.pong_unsent = true;
                        }
                        self.state = ReadState::Header;
                    }
                    if data_frame && take > 0 {
                        return true;
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while !self.write_out.is_empty() {
                let mut inner = Pin::new(&mut self.inner);
                match inner.as_mut().poll_write(cx, &self.write_out)? {
                    Poll::Ready(0) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ws: 写入 0 字节",
                        )));
                    }
                    Poll::Ready(n) => {
                        self.write_out.advance(n);
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            if let Some(payload) = self.deferred_pong.take() {
                self.encode_frame(&payload, 0xA);
                continue;
            }
            break;
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }

    fn flush_pong_if_needed(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.pong_unsent {
            return Ok(());
        }
        match self.flush_pending(cx) {
            Poll::Ready(Ok(())) => {
                if let Poll::Ready(()) = Pin::new(&mut self.inner).poll_flush(cx)? {
                    self.pong_unsent = false;
                }
                Ok(())
            }
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Ok(()),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// 推进惰性 WebSocket Early-Data 握手直至完成 `101 Switching Protocols`。
    fn poll_advance_handshake(
        &mut self,
        cx: &mut Context<'_>,
        is_write_side: bool,
    ) -> Poll<io::Result<()>> {
        let save_waker = |slot: &mut Option<Waker>, w: &Waker| {
            *slot = Some(w.clone());
        };
        let callers_waker = cx.waker().clone();
        loop {
            match &mut self.handshake {
                WsHandshakeState::Established => {
                    self.wake_handshake_counterpart(is_write_side);
                    return Poll::Ready(Ok(()));
                }
                WsHandshakeState::PendingEarly { .. } => {
                    self.start_early_handshake(&[]);
                }
                WsHandshakeState::Writing { req, deadline } => {
                    if deadline.as_mut().poll(cx).is_ready() {
                        self.wake_handshake_counterpart(is_write_side);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "ws: Early-Data 握手写出超时 (8s)",
                        )));
                    }
                    while !req.is_empty() {
                        match Pin::new(&mut self.inner).poll_write(cx, req) {
                            Poll::Ready(Ok(0)) => {
                                self.wake_handshake_counterpart(is_write_side);
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "ws: Early-Data 握手写入 0 字节",
                                )));
                            }
                            Poll::Ready(Ok(n)) => req.advance(n),
                            Poll::Ready(Err(e)) => {
                                self.wake_handshake_counterpart(is_write_side);
                                return Poll::Ready(Err(e));
                            }
                            Poll::Pending => {
                                save_waker(
                                    if is_write_side {
                                        &mut self.handshake_write_waker
                                    } else {
                                        &mut self.handshake_read_waker
                                    },
                                    &callers_waker,
                                );
                                return Poll::Pending;
                            }
                        }
                    }
                    match Pin::new(&mut self.inner).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {}
                        Poll::Ready(Err(e)) => {
                            self.wake_handshake_counterpart(is_write_side);
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            save_waker(
                                if is_write_side {
                                    &mut self.handshake_write_waker
                                } else {
                                    &mut self.handshake_read_waker
                                },
                                &callers_waker,
                            );
                            return Poll::Pending;
                        }
                    }
                    let old = std::mem::replace(&mut self.handshake, WsHandshakeState::Established);
                    let WsHandshakeState::Writing { deadline, .. } = old else {
                        unreachable!();
                    };
                    self.handshake = WsHandshakeState::Reading {
                        head: Vec::with_capacity(512),
                        deadline,
                    };
                }
                WsHandshakeState::Reading { head, deadline } => {
                    if deadline.as_mut().poll(cx).is_ready() {
                        self.wake_handshake_counterpart(is_write_side);
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "ws: Early-Data 101 应答超时 (8s)",
                        )));
                    }
                    loop {
                        let mut one = [0u8; 1];
                        let mut rb = ReadBuf::new(&mut one);
                        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                if rb.filled().is_empty() {
                                    self.wake_handshake_counterpart(is_write_side);
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "ws: 握手响应中断",
                                    )));
                                }
                                head.push(one[0]);
                                if head.len() > MAX_HEADER_BUF {
                                    self.wake_handshake_counterpart(is_write_side);
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "ws: 响应头过长",
                                    )));
                                }
                                if head.ends_with(b"\r\n\r\n") {
                                    let status = {
                                        let head_str = String::from_utf8_lossy(head);
                                        head_str.lines().next().unwrap_or_default().to_string()
                                    };
                                    if !status.contains("101") {
                                        self.wake_handshake_counterpart(is_write_side);
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            format!("ws: 握手失败 {status}"),
                                        )));
                                    }
                                    tracing::debug!("ws: Early-Data 客户端握手完成（101）");
                                    self.handshake = WsHandshakeState::Established;
                                    break;
                                }
                            }
                            Poll::Ready(Err(e)) => {
                                self.wake_handshake_counterpart(is_write_side);
                                return Poll::Ready(Err(e));
                            }
                            Poll::Pending => {
                                save_waker(
                                    if is_write_side {
                                        &mut self.handshake_write_waker
                                    } else {
                                        &mut self.handshake_read_waker
                                    },
                                    &callers_waker,
                                );
                                return Poll::Pending;
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.v2ray_http_upgrade {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if let WsHandshakeState::PendingEarly { fallback_timer, .. } = &mut this.handshake {
            if fallback_timer.as_mut().poll(cx).is_pending() {
                // 等待短暂窗口让客户端首写有机会携带 Sec-WebSocket-Protocol Early-Data
                this.handshake_read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            this.start_early_handshake(&[]);
        }
        if !matches!(this.handshake, WsHandshakeState::Established) {
            std::task::ready!(this.poll_advance_handshake(cx, false))?;
        }
        loop {
            this.flush_pong_if_needed(cx)?;
            if !this.pending.is_empty() {
                let n = this.pending.len().min(buf.remaining());
                buf.put_slice(&this.pending[..n]);
                this.pending.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            this.try_progress();
            this.flush_pong_if_needed(cx)?;
            if !this.pending.is_empty() {
                continue;
            }
            if this.read_closed {
                return Poll::Ready(Ok(()));
            }
            // 从底层读原始字节
            this.raw.reserve(16 * 1024);
            let spare = this.raw.spare_capacity_mut();
            let mut rb = ReadBuf::uninit(spare);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let filled = rb.filled().len();
            if filled == 0 {
                this.read_closed = true;
                return Poll::Ready(Ok(()));
            }
            // SAFETY: filled 字节刚被 poll_read 初始化
            unsafe { this.raw.advance_mut(filled) };
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.v2ray_http_upgrade {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if matches!(this.handshake, WsHandshakeState::PendingEarly { .. }) {
            let taken = this.start_early_handshake(buf);
            if taken > 0 {
                // 尽力立刻写出 Upgrade 请求（写不完留待后续 poll_flush/poll_read 推进）
                if let Poll::Ready(Err(e)) = this.poll_advance_handshake(cx, true) {
                    return Poll::Ready(Err(e));
                }
                return Poll::Ready(Ok(taken));
            }
        }
        if !matches!(this.handshake, WsHandshakeState::Established) {
            std::task::ready!(this.poll_advance_handshake(cx, true))?;
        }
        // 1. 如果缓冲区中还有未写出的数据（含待发 Pong），必须先完全排空；排空受阻返回 Pending，尚未消费 buf
        if !this.write_out.is_empty() || this.deferred_pong.is_some() {
            match this.flush_pending(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    this.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
        }
        if this.write_closed || this.read_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "ws: 已关闭",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // 2. 严格按块分帧编码（最多 16KB，避免大包塞爆缓冲区，且只回报实际吞入缓冲区的字节数）
        let take = buf.len().min(16 * 1024);
        let op = this.write_opcode;
        this.encode_frame(&buf[..take], op);

        // 3. 尽力向底层流冲刷（冲刷不完留在 write_out，由后续 poll_write 或 poll_flush 继续推进；真实 I/O 错误直接向上返回）
        match this.flush_pending(cx) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
            }
            Poll::Ready(Ok(())) => {}
        }

        // 4. 返回已成功编码入缓冲区的有效明文字节数
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !matches!(this.handshake, WsHandshakeState::Established) {
            std::task::ready!(this.poll_advance_handshake(cx, true))?;
        }
        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                this.pong_unsent = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.v2ray_http_upgrade {
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        }
        if !matches!(this.handshake, WsHandshakeState::Established) {
            std::task::ready!(this.poll_advance_handshake(cx, true))?;
        }
        // WebSocket 无传输层半关闭语义：客户端写半关闭（如 HTTP 请求发完即 TCP FIN）时，
        // 只标记写侧结束并刷出待发帧，绝不发 Close(0x8) 帧或 TLS CloseNotify，
        // 否则服务端与本地 poll_read 会立刻截断仍在回传的响应。
        this.write_closed = true;
        match this.flush_pending(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                this.pong_unsent = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                this.write_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

/// 解析帧头：返回 (fin, opcode, masked, payload_len, header_len)
fn parse_header(raw: &[u8]) -> Option<(bool, u8, bool, usize, usize)> {
    if raw.len() < 2 {
        return None;
    }
    let b0 = raw[0];
    let b1 = raw[1];
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0f;
    let masked = b1 & 0x80 != 0;
    let len7 = (b1 & 0x7f) as usize;
    let (len, header_len) = match len7 {
        126 => {
            if raw.len() < 4 {
                return None;
            }
            (u16::from_be_bytes([raw[2], raw[3]]) as usize, 4)
        }
        127 => {
            if raw.len() < 10 {
                return None;
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&raw[2..10]);
            let len64 = u64::from_be_bytes(b);
            let len = usize::try_from(len64)
                .ok()
                .filter(|&n| n <= MAX_FRAME)
                .unwrap_or(MAX_FRAME + 1);
            (len, 10)
        }
        n => (n, 2),
    };
    Some((fin, opcode, masked, len, header_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn echo_pair() -> (
        WsStream<tokio::io::DuplexStream>,
        WsStream<tokio::io::DuplexStream>,
    ) {
        let (a, b) = tokio::io::duplex(8192);
        let cfg = WsConfig {
            path: "/ws".into(),
            headers: vec![("Host".into(), "example.com".into())],
            v2ray_http_upgrade: false,
        };
        let server = tokio::spawn(async move { ws_handshake_server(b).await.unwrap() });
        let client = ws_handshake_client(a, "example.com", &cfg).await.unwrap();
        let server = server.await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn handshake_and_roundtrip() {
        let (mut c, mut s) = echo_pair().await;
        c.write_all(b"hello-ws").await.unwrap();
        let mut buf = [0u8; 8];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-ws");
        s.write_all(b"ok!").await.unwrap();
        let mut buf = [0u8; 3];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok!");
    }

    #[tokio::test]
    async fn large_frame_roundtrip() {
        let (mut c, mut s) = echo_pair().await;
        let payload: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        let payload2 = payload.clone();
        tokio::spawn(async move {
            c.write_all(&payload2).await.unwrap();
        });
        let mut got = vec![0u8; payload.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn half_close() {
        let (mut c, mut s) = echo_pair().await;
        c.write_all(b"x").await.unwrap();
        c.shutdown().await.unwrap();
        let mut buf = [0u8; 1];
        use tokio::io::AsyncReadExt;
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(buf[0], b'x');
    }

    #[tokio::test]
    async fn test_text_frame_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut c, mut s) = echo_pair().await;
        // 客户端将写操作码设为 0x1 (文本帧)
        c.set_write_opcode(0x1);
        c.write_all(b"hello text websocket").await.unwrap();
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello text websocket");
    }

    #[tokio::test]
    async fn ping_echoes_payload_on_read_only_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut c, mut s) = echo_pair().await;
        // 服务端发出带载荷的 Ping 帧（unmasked），随后发送应用数据，然后再发第二个 Ping
        s.encode_frame(b"hb-1", 0x9);
        s.write_all(b"after-ping").await.unwrap();
        s.flush().await.unwrap();

        // 客户端仅调用 read（永不调用 write/flush），必须能读到数据并自动将 Pong 回写到底层
        let mut buf = [0u8; 32];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"after-ping");

        // 服务端底层收到的应当是一个带有 "hb-1" 载荷的客户端 Pong (0xA) 帧
        let mut raw_pong = [0u8; 16];
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            s.inner.read(&mut raw_pong),
        )
        .await
        .expect("read pong timeout")
        .unwrap();
        assert!(
            got >= 2 + 4 + 4,
            "expected masked Pong frame, got {got} bytes"
        );
        assert_eq!(raw_pong[0] & 0x0f, 0xA);
        assert_eq!(raw_pong[1] & 0x7f, 4);
        let key = &raw_pong[2..6];
        let unmasked: Vec<u8> = raw_pong[6..10]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ key[i % 4])
            .collect();
        assert_eq!(&unmasked, b"hb-1");
    }

    #[tokio::test]
    async fn half_close_write_preserves_downstream_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut c, mut s) = echo_pair().await;
        c.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        c.shutdown().await.unwrap();

        let mut req = [0u8; 18];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"GET / HTTP/1.0\r\n\r\n");

        // 写侧半关闭后，服务端依然能回写响应，客户端必须能完整读出
        s.write_all(b"HTTP/1.0 200 OK\r\n\r\nbody").await.unwrap();
        s.flush().await.unwrap();
        let mut resp = [0u8; 23];
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.0 200 OK\r\n\r\nbody");
    }

    #[test]
    fn parse_ws_early_data_path_strips_ed_query_cleanly() {
        assert_eq!(
            parse_ws_early_data_path("/uuid?ed=2048"),
            ("/uuid".into(), 2048)
        );
        assert_eq!(
            parse_ws_early_data_path("/ws?foo=1&ed=1024&bar=2"),
            ("/ws?foo=1&bar=2".into(), 1024)
        );
        assert_eq!(parse_ws_early_data_path("/ws"), ("/ws".into(), 0));
    }

    #[tokio::test]
    async fn early_data_sends_first_payload_in_sec_websocket_protocol() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, mut b) = tokio::io::duplex(8192);
        let cfg = WsConfig {
            path: "/vless?ed=2048".into(),
            headers: vec![("Host".into(), "cdn.example.com".into())],
            v2ray_http_upgrade: false,
        };
        let mut client = ws_handshake_client(a, "cdn.example.com", &cfg)
            .await
            .unwrap();

        let srv = tokio::spawn(async move {
            let mut req_buf = Vec::new();
            let mut one = [0u8; 1];
            loop {
                let n = b.read(&mut one).await.unwrap();
                assert!(n > 0);
                req_buf.push(one[0]);
                if req_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(
                req_text.starts_with("GET /vless HTTP/1.1\r\n"),
                "{req_text}"
            );
            let proto = req_text
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Protocol: "))
                .expect("Sec-WebSocket-Protocol header present")
                .trim()
                .to_string();
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(proto)
                .unwrap();
            assert_eq!(&decoded, b"vless-early");

            let accept_key = req_text
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap()
                .trim()
                .to_string();
            let accept = compute_ws_accept(&accept_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            b.write_all(resp.as_bytes()).await.unwrap();
            let mut ws = ws_handshake_after_101(b).await.unwrap();
            ws.write_all(b"pong-early").await.unwrap();
            ws.flush().await.unwrap();
        });

        client.write_all(b"vless-early").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 10];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong-early");
        srv.await.unwrap();
    }
}
