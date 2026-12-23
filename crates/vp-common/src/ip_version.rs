//! 节点出站 IP 版本策略（对标 Mihomo/Clash `ip-version`）。

use std::net::{IpAddr, SocketAddr};

/// 节点出站 IP 版本策略（`dual` / `ipv4` / `ipv6` / `ipv4-prefer` / `ipv6-prefer`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpVersion {
    /// 双栈均衡（同时允许 IPv4 与 IPv6）
    #[default]
    Dual,
    /// 仅使用 IPv4
    Ipv4,
    /// 仅使用 IPv6
    Ipv6,
    /// 优先 IPv4，必要时回退 IPv6
    Ipv4Prefer,
    /// 优先 IPv6，必要时回退 IPv4
    Ipv6Prefer,
}

impl<'de> serde::Deserialize<'de> for IpVersion {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        IpVersion::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "无效 ip-version 值: {raw:?}（应为 dual/ipv4/ipv6/ipv4-prefer/ipv6-prefer）"
            ))
        })
    }
}

impl IpVersion {
    /// 从配置字符串解析（不区分大小写，兼容连字符与下划线别名）。
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dual" => Some(Self::Dual),
            "ipv4" | "v4" => Some(Self::Ipv4),
            "ipv6" | "v6" => Some(Self::Ipv6),
            "ipv4-prefer" | "ipv4_prefer" | "prefer-ipv4" | "prefer_ipv4" => Some(Self::Ipv4Prefer),
            "ipv6-prefer" | "ipv6_prefer" | "prefer-ipv6" | "prefer_ipv6" => Some(Self::Ipv6Prefer),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dual => "dual",
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Ipv4Prefer => "ipv4-prefer",
            Self::Ipv6Prefer => "ipv6-prefer",
        }
    }

    pub fn allows_v4(self) -> bool {
        !matches!(self, Self::Ipv6)
    }

    pub fn allows_v6(self) -> bool {
        !matches!(self, Self::Ipv4)
    }

    /// 按策略过滤并重排已解析地址列表。
    pub fn filter_and_sort_addrs(self, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        match self {
            Self::Dual => addrs,
            Self::Ipv4 => addrs.into_iter().filter(|a| a.is_ipv4()).collect(),
            Self::Ipv6 => addrs.into_iter().filter(|a| a.is_ipv6()).collect(),
            Self::Ipv4Prefer => {
                let (mut v4, v6): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv4());
                v4.extend(v6);
                v4
            }
            Self::Ipv6Prefer => {
                let (mut v6, v4): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|a| a.is_ipv6());
                v6.extend(v4);
                v6
            }
        }
    }

    /// 按策略过滤并重排已解析 IP 列表。
    pub fn filter_and_sort_ips(self, ips: Vec<IpAddr>) -> Vec<IpAddr> {
        match self {
            Self::Dual => ips,
            Self::Ipv4 => ips.into_iter().filter(|ip| ip.is_ipv4()).collect(),
            Self::Ipv6 => ips.into_iter().filter(|ip| ip.is_ipv6()).collect(),
            Self::Ipv4Prefer => {
                let (mut v4, v6): (Vec<_>, Vec<_>) = ips.into_iter().partition(|ip| ip.is_ipv4());
                v4.extend(v6);
                v4
            }
            Self::Ipv6Prefer => {
                let (mut v6, v4): (Vec<_>, Vec<_>) = ips.into_iter().partition(|ip| ip.is_ipv6());
                v6.extend(v4);
                v6
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parse_and_filter_ip_version() {
        assert_eq!(IpVersion::parse("ipv6"), Some(IpVersion::Ipv6));
        assert_eq!(IpVersion::parse("IPv6-Prefer"), Some(IpVersion::Ipv6Prefer));
        assert_eq!(IpVersion::parse("prefer_ipv4"), Some(IpVersion::Ipv4Prefer));
        assert_eq!(IpVersion::parse("dual"), Some(IpVersion::Dual));
        assert_eq!(IpVersion::parse("bogus"), None);

        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443);
        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);
        assert_eq!(
            IpVersion::Ipv6.filter_and_sort_addrs(vec![v4, v6]),
            vec![v6]
        );
        assert_eq!(
            IpVersion::Ipv4.filter_and_sort_addrs(vec![v4, v6]),
            vec![v4]
        );
        assert_eq!(
            IpVersion::Ipv6Prefer.filter_and_sort_addrs(vec![v4, v6]),
            vec![v6, v4]
        );
        assert_eq!(
            IpVersion::Ipv4Prefer.filter_and_sort_addrs(vec![v6, v4]),
            vec![v4, v6]
        );
    }
}
