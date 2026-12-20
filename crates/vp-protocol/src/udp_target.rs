//! UDP 转发目标的统一裁决。
//!
//! TUN / Fake-IP 场景下，数据报里的目标 IP 常常是只在本机有意义的虚拟地址
//! （198.18.x.x）。协议出站发送时必须用"实际转发目标"：会话目标是域名就发域名，
//! 只有确实需要 IP 的协议栈（WireGuard / OpenVPN / MASQUE / packetaddr）才解析。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use vp_common::{DstAddr, Host, Result};
use vp_core::UdpPacket;

/// 能承载域名的协议直接调用它取目标地址。
pub fn effective_udp_dst(target: &DstAddr, pkt: &UdpPacket) -> DstAddr {
    vp_core::effective_udp_dst(target, pkt)
}

/// 只能承载 IP 的协议栈：把统一目标解析成 SocketAddr。
pub async fn resolve_udp_dst(target: &DstAddr, pkt: &UdpPacket) -> Result<SocketAddr> {
    resolve_dst_socket(&effective_udp_dst(target, pkt)).await
}

/// 只能携带 IP 的协议栈（WireGuard / OpenVPN / MASQUE / packetaddr）：
/// 会话目标是域名时在建立会话阶段解析一次，这类协议的一条会话只服务一个目标。
///
/// 返回 `None` 表示会话目标是具体 IP，后续数据报沿用各自的目标地址
/// （保持 Full-Cone / 多点目标语义）。
pub async fn ip_only_session_target(target: &DstAddr) -> Result<Option<SocketAddr>> {
    match &target.host {
        Host::Ip(_) => Ok(None),
        Host::Domain(_) => {
            let s = resolve_dst_socket(target).await?;
            if s.ip().is_unspecified() {
                return Err(vp_common::Error::Addr(format!(
                    "UDP 会话目标 {} 无法解析为 IP",
                    target
                )));
            }
            Ok(Some(s))
        }
    }
}

/// 只能携带 IP 的协议栈发送时的目标地址裁决。
pub fn ip_only_dst(fixed: Option<SocketAddr>, pkt: &UdpPacket) -> SocketAddr {
    match fixed {
        Some(addr) => addr,
        None => match pkt.dst.ip() {
            IpAddr::V4(_) => pkt.dst,
            IpAddr::V6(_) => pkt.dst,
        },
    }
}

/// 把目标地址解析成 SocketAddr（域名走全局解析器，再退回系统解析）。
pub async fn resolve_dst_socket(dst: &DstAddr) -> Result<SocketAddr> {
    match &dst.host {
        Host::Ip(ip) => Ok(SocketAddr::new(*ip, dst.port)),
        Host::Domain(d) => {
            if let Some((resolver, ipv6)) = vp_transport::global_node_resolver() {
                if let Ok(ips) = resolver.resolve_domain(d, ipv6).await {
                    if let Some(ip) = ips.first() {
                        return Ok(SocketAddr::new(*ip, dst.port));
                    }
                }
            }
            if let Ok(mut it) = tokio::net::lookup_host((d.as_str(), dst.port)).await {
                if let Some(addr) = it.next() {
                    return Ok(addr);
                }
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), dst.port))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use std::net::{IpAddr, Ipv6Addr};

    fn pkt(dst: &str) -> UdpPacket {
        UdpPacket {
            src: "172.19.0.2:12000".parse().unwrap(),
            dst: dst.parse().unwrap(),
            data: Bytes::from_static(b"x"),
        }
    }

    #[test]
    fn domain_target_wins_over_fake_ip() {
        let target = DstAddr::new("www.example.com", 443);
        let d = effective_udp_dst(&target, &pkt("198.18.0.7:443"));
        assert_eq!(d.host, Host::Domain("www.example.com".into()));
        assert_eq!(d.port, 443);
    }

    #[test]
    fn placeholder_targets_fall_back_to_session_target() {
        let target = DstAddr::ip("203.0.113.9".parse().unwrap(), 5353);
        for placeholder in ["0.0.0.0:5353", "127.0.0.1:5353"] {
            let d = effective_udp_dst(&target, &pkt(placeholder));
            assert_eq!(d.host.to_string(), "203.0.113.9");
        }
    }

    #[test]
    fn per_datagram_target_is_kept_for_multi_target_sessions() {
        let target = DstAddr::ip("203.0.113.9".parse().unwrap(), 443);
        let d = effective_udp_dst(&target, &pkt("198.51.100.20:8443"));
        assert_eq!(d.host.to_string(), "198.51.100.20");
        assert_eq!(d.port, 8443);
    }

    #[test]
    fn ip_only_dst_uses_resolved_session_target() {
        let fixed: SocketAddr = "203.0.113.9:443".parse().unwrap();
        assert_eq!(ip_only_dst(Some(fixed), &pkt("198.18.0.7:443")), fixed);
        // 会话目标本身是 IP 时沿用数据报目标（多点目标语义不变）
        assert_eq!(
            ip_only_dst(None, &pkt("198.51.100.20:8443")).to_string(),
            "198.51.100.20:8443"
        );
        // IPv6 目标同样保留
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(ip_only_dst(None, &pkt("[2001:db8::1]:443")), v6);
    }

    #[tokio::test]
    async fn ip_only_session_target_passes_ips_through() {
        let ip_target = DstAddr::ip("203.0.113.9".parse().unwrap(), 443);
        assert_eq!(ip_only_session_target(&ip_target).await.unwrap(), None);
    }

    #[tokio::test]
    async fn resolve_dst_socket_returns_ip_for_literal() {
        let target = DstAddr::ip("203.0.113.9".parse().unwrap(), 443);
        assert_eq!(
            resolve_dst_socket(&target).await.unwrap(),
            "203.0.113.9:443".parse::<SocketAddr>().unwrap()
        );
        let v6 = DstAddr::ip(IpAddr::V6(Ipv6Addr::LOCALHOST), 53);
        assert_eq!(
            resolve_dst_socket(&v6).await.unwrap(),
            "[::1]:53".parse::<SocketAddr>().unwrap()
        );
    }
}
