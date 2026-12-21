//! DIRECT 出站：本地直连（域名经 vp-dns 解析）。

use std::sync::Arc;

use async_trait::async_trait;

use vp_common::{DstAddr, Error, Host, Result};
use vp_core::{Outbound, PacketConn, PacketSend, ProxyStream, Session, UdpPacket};
use vp_dns::Resolver;

#[derive(Clone)]
pub struct DirectOutbound {
    dns: Arc<Resolver>,
    ipv6: bool,
}

impl DirectOutbound {
    pub fn new(dns: Arc<Resolver>, ipv6: bool) -> Self {
        DirectOutbound { dns, ipv6 }
    }

    pub async fn resolve(&self, dst: &DstAddr) -> Result<Vec<std::net::SocketAddr>> {
        match &dst.host {
            Host::Ip(ip) => Ok(vec![std::net::SocketAddr::new(*ip, dst.port)]),
            Host::Domain(domain) => match self.dns.resolve_domain(domain, self.ipv6).await {
                Ok(ips) if !ips.is_empty() => Ok(ips
                    .iter()
                    .map(|ip| std::net::SocketAddr::new(*ip, dst.port))
                    .collect()),
                Ok(_) | Err(_) => {
                    // 若主 DNS 解析未拿到有效 IP（如纯 IPv6 探测域名仅有 AAAA 记录，或无 A 记录），
                    // 平滑降级至系统原生解析器，避免直接报错中断直连
                    if let Ok(lookup) = tokio::net::lookup_host((domain.as_str(), dst.port)).await {
                        let addrs: Vec<_> = lookup.collect();
                        if !addrs.is_empty() {
                            return Ok(addrs);
                        }
                    }
                    // 若默认配置为非 IPv6，尝试额外查询 AAAA 记录作为兜底
                    if !self.ipv6 {
                        if let Ok(v6_ips) = self.dns.resolve_domain(domain, true).await {
                            if !v6_ips.is_empty() {
                                return Ok(v6_ips
                                    .iter()
                                    .map(|ip| std::net::SocketAddr::new(*ip, dst.port))
                                    .collect());
                            }
                        }
                    }
                    Err(Error::Addr(format!("无法解析 {dst}")))
                }
            },
        }
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn name(&self) -> &str {
        "DIRECT"
    }

    async fn connect_stream(&self, sess: &Session, dst: &DstAddr) -> Result<Box<dyn ProxyStream>> {
        // UoT 魔法地址不是真域名：在本地承接，数据报经直连 UDP 收发。
        // 协议服务端监听器（ss / vless / trojan / anytls / naive …）都经此拨号目标，
        // 在这一处处理即可让它们全部支持客户端的 udp-over-tcp
        if crate::uot::is_magic(dst) {
            let (near, far) = tokio::io::duplex(64 * 1024);
            let mut sess = sess.clone();
            sess.dst = dst.clone();
            let egress = crate::uot::UdpEgress::Fixed(Arc::new(self.clone()));
            tokio::spawn(async move {
                if let Err(e) = crate::uot::serve_client(egress, sess, Box::new(far)).await {
                    tracing::debug!("uot 服务侧中继结束: {e}");
                }
            });
            return Ok(Box::new(near));
        }
        // 防止意外将流量直连回环到自身入站端口形成死循环
        if let Some(in_port) = sess.inbound_port {
            if dst.port == in_port {
                match &dst.host {
                    Host::Ip(ip) if ip.is_loopback() => {
                        return Err(Error::Proto("检测到直接回环死循环 (loopback to inbound)"));
                    }
                    Host::Domain(d)
                        if d.eq_ignore_ascii_case("localhost")
                            || d == "127.0.0.1"
                            || d == "::1" =>
                    {
                        return Err(Error::Proto("检测到直接回环死循环 (loopback to inbound)"));
                    }
                    _ => {}
                }
            }
        }
        let addrs = self.resolve(dst).await?;
        if addrs.is_empty() {
            return Err(Error::Addr(format!("无法解析 {dst}")));
        }
        // 多地址（CDN/双栈）并发竞速：避免单个失效地址吃光系统级连接超时
        let tcp = vp_transport::dial_addrs_multi(
            &addrs,
            &dst.host.to_string(),
            dst.port,
            std::time::Duration::from_secs(8),
        )
        .await?;
        Ok(Box::new(tcp))
    }

    fn support_udp(&self) -> bool {
        true
    }

    async fn connect_packet(&self, _sess: &Session, dst: &DstAddr) -> Result<Box<dyn PacketConn>> {
        let bind: std::net::SocketAddr = if dst.host.is_ip() && dst.host.to_string().contains(':') {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let sock = vp_transport::create_udp_socket(bind)?;
        let target = match &dst.host {
            Host::Ip(ip) => std::net::SocketAddr::new(*ip, dst.port),
            Host::Domain(d) => {
                let ips = self.dns.resolve_domain(d, self.ipv6).await?;
                let ip = ips
                    .first()
                    .copied()
                    .ok_or_else(|| Error::Dns(format!("未解析到域名 {d} 的 IP 地址")))?;
                std::net::SocketAddr::new(ip, dst.port)
            }
        };
        sock.connect(target).await?;
        Ok(Box::new(DirectPacket {
            sock: std::sync::Arc::new(sock),
            target,
            recv_buf: vp_common::get_udp_buf()
                .ok_or_else(|| vp_common::Error::Other("UDP buffer budget exhausted".into()))?,
        }))
    }
}

pub struct DirectPacket {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    target: std::net::SocketAddr,
    /// 会话级复用接收缓冲：每次 recv 不再新分配 64KB
    recv_buf: vp_common::UdpRecvBuf,
}

/// DIRECT UDP 直发句柄：NAT 命中会话时上行数据报绕过 mpsc 队列零调度发包，压低 Jitter
struct DirectSendHandle {
    sock: std::sync::Arc<tokio::net::UdpSocket>,
}

#[async_trait]
impl PacketSend for DirectSendHandle {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        self.sock.send(&pkt.data).await?;
        Ok(())
    }
}

#[async_trait]
impl PacketConn for DirectPacket {
    async fn send(&self, pkt: &UdpPacket) -> Result<()> {
        self.sock.send(&pkt.data).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<UdpPacket> {
        let n = self.sock.recv(self.recv_buf.buf_mut()).await?;
        // 只按实际长度拷贝一份到 Bytes，缓冲本身留在会话里继续用
        Ok(UdpPacket {
            src: self.target,
            dst: self.target,
            data: bytes::Bytes::copy_from_slice(&self.recv_buf.buf()[..n]),
        })
    }

    fn send_handle(&self) -> Option<std::sync::Arc<dyn PacketSend>> {
        Some(std::sync::Arc::new(DirectSendHandle {
            sock: self.sock.clone(),
        }))
    }
}
