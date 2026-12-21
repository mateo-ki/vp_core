//! VP_Core 核心抽象层。
//!
//! 依赖方向的最底层：定义流/出站/入站/路由器/转发引擎，
//! 不依赖任何具体协议与配置实现。

pub mod adaptive;
pub mod conn_table;
pub mod consts;
pub mod gate;
pub mod inbound;
pub mod outbound;
pub mod rate_limit;
pub mod router;
pub mod session;
pub mod sniff;
#[cfg(target_os = "linux")]
pub mod splice;
pub mod stream;
pub mod tunnel;
pub mod user;

pub use conn_table::{CancelToken, ConnMeta, ConnSnapshot, ConnTable};
pub use gate::{InboundGate, KnockGate, RrlDecision, UdpRrlLimiter};
pub use inbound::{Inbound, InboundCtx};
pub use outbound::{ChainedOutbound, Outbound};
pub use rate_limit::{BandwidthLimiter, BrutalPacer, TokenBucket};
pub use router::{
    DestinationTrace, DnsTrace, GroupMemberTrace, GroupStepTrace, LeafOutboundTrace, Resolution,
    RouteTrace, Router, RuleHit, RuleHitDetail, RuleMatchTrace, SessionTrace,
};
pub use session::{Network, Session};
pub use sniff::{
    PeekedStream, SniffProto, parse_http_host, parse_tls_sni, sniff_cache_clear, sniff_cache_get,
    sniff_cache_put, sniff_stream, sniff_tcp_stream_cached,
};
pub use stream::{PacketConn, PacketSend, ProxyStream, UdpPacket, effective_udp_dst};
pub use tunnel::{RelayHook, relay};
pub use user::{UserAccount, UserManager, UserSnapshot};
