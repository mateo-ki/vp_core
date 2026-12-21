//! 流与数据报抽象：一切协议流量归约为这两类对象。

use bytes::Bytes;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};

use vp_common::Result;

/// TCP 型字节流（内核内统一流对象）。
///
/// 不再使用 blanket impl：`raw_socket_fd` 必须能区分"裸 socket"与"封装流"，
/// 这是 Linux splice 零拷贝快速路径的安全判据 —— 封装层（加密/混淆/嗅探）
/// 内部可能持有未消费的缓冲字节，旁路直拷会丢数据，必须回退通用泵。
pub trait ProxyStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    /// 仅当对象本身就是一条裸 TCP socket 时返回其引用（Linux splice 零拷贝判据）。
    /// 返回引用而非裸 fd：splice 泵需要 tokio 的就绪机制（readable/writable），
    /// 对已注册的 fd 重复 AsyncFd 注册会被拒绝。
    fn raw_socket(&self) -> Option<&tokio::net::TcpStream> {
        None
    }

    /// 预读/嗅探层中未消费的字节（若存在）
    fn unconsumed_peek(&self) -> Option<&[u8]> {
        None
    }

    /// 标记已消费预读字节（与 unconsumed_peek 配合，在切入 splice 前排空）
    fn consume_peek(&mut self, _len: usize) {}

    /// XTLS Vision 收到 PaddingDirect 后，下行改为绕过外层 TLS、直接读底层连接。
    /// 实现者须先交出已解密未读的明文，再交出已收到但未解密的原始字节，此后直读底层；
    /// 写方向不受影响。返回 false 表示做不到（调用方应报错，而不是把裸数据当 TLS 记录解析）。
    fn switch_to_raw_read(&mut self) -> bool {
        false
    }
}

/// 裸 socket：ProxyStream + raw_socket_fd 全开。
impl ProxyStream for tokio::net::TcpStream {
    fn raw_socket(&self) -> Option<&tokio::net::TcpStream> {
        Some(self)
    }

    /// 本身没有外层 TLS，"直读底层"天然成立
    fn switch_to_raw_read(&mut self) -> bool {
        true
    }
}

/// 封装流：仅 ProxyStream，raw_socket 维持 None。
macro_rules! impl_proxy_stream {
    ($($t:ty),+ $(,)?) => {$(
        impl ProxyStream for $t {}
    )+};
}

// 测试与 TUN 用户态栈用的内存流
impl_proxy_stream![tokio::io::DuplexStream, tokio::io::SimplexStream];

/// 装箱透传：探测穿透 Box（relay 收到的正是 Box<dyn ProxyStream>）。
impl ProxyStream for Box<dyn ProxyStream> {
    fn raw_socket(&self) -> Option<&tokio::net::TcpStream> {
        (**self).raw_socket()
    }

    fn unconsumed_peek(&self) -> Option<&[u8]> {
        (**self).unconsumed_peek()
    }

    fn consume_peek(&mut self, len: usize) {
        (**self).consume_peek(len);
    }

    fn switch_to_raw_read(&mut self) -> bool {
        (**self).switch_to_raw_read()
    }
}

/// UDP 型数据报
#[derive(Debug, Clone)]
pub struct UdpPacket {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub data: Bytes,
}

/// 数据报的实际转发目标（`PacketConn::send` 用）。
///
/// 优先级：
/// 1. 会话目标本身是域名（TUN Fake-IP 反查、嗅探还原、SOCKS5 域名请求）——
///    直接交域名给远端解析，绝不把 198.18.x.x 这类只在本机有意义的地址发出去；
/// 2. 数据报自带的是占位地址（0.0.0.0 / 回环）且会话目标是具体 IP —— 用会话目标；
/// 3. 其余情况（多点目标协议、packetaddr 全锥形）沿用数据报自己的目标 IP。
pub fn effective_udp_dst(target: &vp_common::DstAddr, pkt: &UdpPacket) -> vp_common::DstAddr {
    use vp_common::{DstAddr, Host};
    match &target.host {
        Host::Domain(_) => target.clone(),
        Host::Ip(t) => {
            if pkt.dst.ip().is_unspecified() || (pkt.dst.ip().is_loopback() && !t.is_loopback()) {
                target.clone()
            } else {
                DstAddr::ip(pkt.dst.ip(), pkt.dst.port())
            }
        }
    }
}

/// UDP 型会话连接
#[async_trait::async_trait]
pub trait PacketConn: Send {
    async fn send(&self, pkt: &UdpPacket) -> Result<()>;
    async fn recv(&mut self) -> Result<UdpPacket>;

    /// 若实现允许跨任务共享发送端（内部为 Arc 化 socket / 无状态发送路径），
    /// 返回直发句柄：NAT 命中会话时上行数据报绕过 mpsc 队列直发，压低端到端 Jitter。
    /// 默认 None（不可共享，维持队列路径）。
    fn send_handle(&self) -> Option<std::sync::Arc<dyn PacketSend>> {
        None
    }
}

/// 可跨任务共享的 UDP 发送句柄（仅需 &self 发送能力）
#[async_trait::async_trait]
pub trait PacketSend: Send + Sync {
    async fn send(&self, pkt: &UdpPacket) -> Result<()>;
}

/// 外来流的通用不透明包装（ipstack / tun / rustls 等无法直接实现本 crate trait 的类型）：
/// 完整转发读写语义，`raw_socket_fd` 恒 None（外来流一律走通用泵）。
pub struct Opaque<S>(pub S);

impl<S: AsyncRead + Unpin> AsyncRead for Opaque<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Opaque<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> ProxyStream for Opaque<S> {}
