//! vp-dns：DNS 解析器（UDP/TCP）+ TTL 缓存。

pub mod consts;
pub mod fakeip;
pub mod server;
pub mod wire;

pub use fakeip::{FakeIpPersister, FakeIpPool};
pub use server::{
    DnsRuntimeHandle, DnsServer, DnsServerConfig, is_fake_ip_filtered, set_global_geosite_db,
};

static BIND_INTERFACE_INDEX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static ROUTING_MARK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static BIND_INTERFACE_NAME: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);
static GLOBAL_FAKE_IP_POOL: std::sync::RwLock<Option<std::sync::Arc<FakeIpPool>>> =
    std::sync::RwLock::new(None);

/// 宿主机（如 Android `VpnService.protect(fd)`）同步保护回调 C-ABI 签名。
/// 返回 `0` 表示保护成功；非 `0` 表示失败（内核将立即关闭套接字并中止拨号）。
pub type SocketProtectFn = unsafe extern "C" fn(
    fd: std::os::raw::c_int,
    user_data: *mut std::ffi::c_void,
) -> std::os::raw::c_int;

#[derive(Clone)]
enum SocketProtectHook {
    C {
        func: SocketProtectFn,
        user_data: usize,
    },
    Rust(std::sync::Arc<dyn Fn(i32) -> bool + Send + Sync>),
}

static SOCKET_PROTECT: std::sync::RwLock<Option<SocketProtectHook>> = std::sync::RwLock::new(None);

/// 注册 C-ABI 同步套接字保护回调（传入 `None` 可清除）。
/// 线程安全；回调会在出站 TCP/UDP/QUIC/DNS 套接字发起 connect/bind/send 前同步触发。
///
/// # Safety
/// 当 `cb` 为 `Some` 时，调用方须保证其在整个使用期内保持有效且可跨线程同步调用，
/// 且 `user_data` 指针在回调被清除前保持有效。
pub unsafe fn set_socket_protect(cb: Option<SocketProtectFn>, user_data: *mut std::ffi::c_void) {
    let mut guard = SOCKET_PROTECT.write().unwrap();
    *guard = cb.map(|func| SocketProtectHook::C {
        func,
        user_data: user_data as usize,
    });
}

/// 注册安全 Rust 闭包作为套接字保护回调（Android JNI / 单元测试用，传入 `None` 清除）。
pub fn set_socket_protect_handler(
    handler: Option<std::sync::Arc<dyn Fn(i32) -> bool + Send + Sync>>,
) {
    let mut guard = SOCKET_PROTECT.write().unwrap();
    *guard = handler.map(SocketProtectHook::Rust);
}

/// 当前是否已注册套接字保护回调
pub fn has_socket_protect() -> bool {
    SOCKET_PROTECT.read().unwrap().is_some()
}

fn protect_socket(socket: &socket2::Socket) -> std::io::Result<()> {
    let hook = SOCKET_PROTECT.read().unwrap().clone();
    let Some(hook) = hook else {
        return Ok(());
    };
    #[cfg(unix)]
    let fd: i32 = {
        use std::os::fd::AsRawFd;
        socket.as_raw_fd()
    };
    #[cfg(windows)]
    let fd = {
        use std::os::windows::io::AsRawSocket;
        socket.as_raw_socket() as i32
    };
    let ok = match hook {
        SocketProtectHook::C { func, user_data } => {
            (unsafe { func(fd, user_data as *mut std::ffi::c_void) }) == 0
        }
        SocketProtectHook::Rust(f) => f(fd),
    };
    if ok {
        Ok(())
    } else {
        tracing::error!("socket protect 回调失败 (fd={fd})，已关闭并中止使用该套接字");
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socket protect failed for fd={fd}"),
        ))
    }
}

/// 设置全局共享的 Fake-IP 池（供 TUN、独立 DNS、redir/tproxy/mixed/socks5/udp 全入站统一分配与反查）
pub fn set_global_fake_ip_pool(pool: Option<std::sync::Arc<FakeIpPool>>) {
    *GLOBAL_FAKE_IP_POOL.write().unwrap() = pool;
}

/// 获取全局共享的 Fake-IP 池
pub fn get_global_fake_ip_pool() -> Option<std::sync::Arc<FakeIpPool>> {
    GLOBAL_FAKE_IP_POOL.read().unwrap().clone()
}

/// 快速反查 Fake-IP 对应的真实域名（若未开启或非 Fake-IP 则返回 None）
pub fn reverse_fake_ip(ip: std::net::IpAddr) -> Option<String> {
    GLOBAL_FAKE_IP_POOL
        .read()
        .unwrap()
        .as_ref()
        .and_then(|p| p.reverse(ip))
}

/// 清空全局 Fake-IP 池所有已分配映射
pub fn flush_global_fake_ip_pool() {
    if let Some(pool) = GLOBAL_FAKE_IP_POOL.read().unwrap().as_ref() {
        pool.clear();
    }
}

/// 设置出站套接字强制绑定的物理网卡索引（TUN 模式防环路）
pub fn set_bind_interface_index(if_idx: u32) {
    BIND_INTERFACE_INDEX.store(if_idx, std::sync::atomic::Ordering::Relaxed);
}

/// 获取当前设置的物理网卡索引
pub fn get_bind_interface_index() -> Option<u32> {
    let idx = BIND_INTERFACE_INDEX.load(std::sync::atomic::Ordering::Relaxed);
    if idx > 0 { Some(idx) } else { None }
}

/// 设置 Linux 出站路由标记（SO_MARK / fwmark，用于 TPROXY / TUN 策略路由防环路）
pub fn set_routing_mark(mark: u32) {
    ROUTING_MARK.store(mark, std::sync::atomic::Ordering::Relaxed);
}

/// 获取当前设置的出站路由标记
pub fn get_routing_mark() -> Option<u32> {
    let m = ROUTING_MARK.load(std::sync::atomic::Ordering::Relaxed);
    if m > 0 { Some(m) } else { None }
}

/// 设置出站强制绑定的物理网卡名称（如 eth0 / en0）
pub fn set_bind_interface_name(name: Option<String>) {
    *BIND_INTERFACE_NAME.write().unwrap() = name.filter(|s| !s.trim().is_empty());
}

/// 获取当前设置的物理网卡名称
pub fn get_bind_interface_name() -> Option<String> {
    BIND_INTERFACE_NAME.read().unwrap().clone()
}

/// 网卡名 → 接口索引。接受三种写法：数字索引、网卡别名（"WLAN"、"以太网"，mihomo 的
/// interface-name 就是这种）、适配器名（"{GUID}" / "\DEVICE\TCPIP_{GUID}"）。
#[cfg(windows)]
pub fn resolve_windows_interface_index(name: &str) -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, GetAdapterIndex,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    if let Ok(idx) = name.parse::<u32>() {
        return Some(idx);
    }
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = std::ffi::OsStr::new(name).encode_wide().collect();
    wide.push(0);
    let mut idx = 0u32;
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) == 0
            && ConvertInterfaceLuidToIndex(&luid, &mut idx) == 0
            && idx > 0
        {
            return Some(idx);
        }
        if GetAdapterIndex(wide.as_ptr(), &mut idx) == 0 && idx > 0 {
            return Some(idx);
        }
    }
    // 每条连接都会走到这里：只提示一次，避免刷屏
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED
        .call_once(|| tracing::warn!("找不到网卡 {name:?}，出站不绑定该网卡（本提示每进程一次）"));
    None
}

/// Windows 出站绑定的网卡：节点专属名称 > 全局名称（interface-name）> 全局索引（TUN 自动探测）。
/// 显式配置优先于自动探测；名称解析失败时退回自动探测的索引
#[cfg(windows)]
fn windows_bind_index(if_name_opt: Option<&str>) -> Option<u32> {
    if_name_opt
        .map(str::to_owned)
        .or_else(get_bind_interface_name)
        .and_then(|n| resolve_windows_interface_index(&n))
        .or_else(get_bind_interface_index)
}

#[cfg(unix)]
fn apply_unix_outbound_opts(
    socket: &socket2::Socket,
    _is_ipv6: bool,
    if_name_opt: Option<&str>,
    _routing_mark_opt: Option<u32>,
) {
    #[cfg(target_os = "linux")]
    {
        let mark = _routing_mark_opt.or_else(get_routing_mark);
        if let Some(m) = mark {
            let _ = socket.set_mark(m);
        }
        let fallback_name = if if_name_opt.is_none() {
            get_bind_interface_name()
        } else {
            None
        };
        let dev = if_name_opt.or(fallback_name.as_deref());
        if let Some(d) = dev {
            let _ = socket.bind_device(Some(d.as_bytes()));
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let idx = if let Some(n) = if_name_opt {
            let cstr = std::ffi::CString::new(n).ok();
            cstr.and_then(|c| {
                let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
                if i > 0 { Some(i) } else { None }
            })
        } else {
            get_bind_interface_index().or_else(|| {
                get_bind_interface_name().and_then(|name| {
                    let cstr = std::ffi::CString::new(name).ok()?;
                    let i = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
                    if i > 0 { Some(i) } else { None }
                })
            })
        };
        if let Some(if_idx) = idx {
            unsafe {
                if _is_ipv6 {
                    let _ = libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IPV6,
                        libc::IPV6_BOUND_IF,
                        &if_idx as *const _ as *const libc::c_void,
                        std::mem::size_of::<u32>() as libc::socklen_t,
                    );
                } else {
                    let _ = libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_BOUND_IF,
                        &if_idx as *const _ as *const libc::c_void,
                        std::mem::size_of::<u32>() as libc::socklen_t,
                    );
                }
            }
        }
    }
}

/// 创建 UDP 套接字，若配置了物理网卡索引/名称或 routing-mark 则自动绑定防止路由环路
pub fn create_udp_socket(bind_addr: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    create_udp_socket_with_opts(bind_addr, None, None)
}

/// 创建带有节点级网卡或路由标记覆盖的 UDP 套接字
pub fn create_udp_socket_with_opts(
    bind_addr: SocketAddr,
    if_name_opt: Option<&str>,
    routing_mark_opt: Option<u32>,
) -> std::io::Result<tokio::net::UdpSocket> {
    let non_loopback = !bind_addr.ip().is_loopback();
    let need_protect = non_loopback && has_socket_protect();
    #[cfg(windows)]
    {
        let _ = routing_mark_opt;
        let if_idx_opt = if non_loopback {
            windows_bind_index(if_name_opt)
        } else {
            None
        };
        if if_idx_opt.is_some() || need_protect {
            let domain = match bind_addr {
                SocketAddr::V4(_) => socket2::Domain::IPV4,
                SocketAddr::V6(_) => socket2::Domain::IPV6,
            };
            let socket =
                socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            socket.set_nonblocking(true)?;
            protect_socket(&socket)?;

            let effective = if let Some(if_idx) = if_idx_opt {
                bind_socket_to_interface(&socket, bind_addr, if_idx)?;
                match (interface_ipv4(if_idx), bind_addr) {
                    (Some(ip), SocketAddr::V4(_)) => SocketAddr::new(std::net::IpAddr::V4(ip), 0),
                    _ => bind_addr,
                }
            } else {
                bind_addr
            };
            socket.bind(&effective.into())?;

            let std_sock: std::net::UdpSocket = socket.into();
            return tokio::net::UdpSocket::from_std(std_sock);
        }
    }
    #[cfg(unix)]
    {
        let has_override = if_name_opt.is_some() || routing_mark_opt.is_some();
        let has_bind_opts = non_loopback
            && (has_override
                || get_routing_mark().is_some()
                || get_bind_interface_name().is_some()
                || get_bind_interface_index().is_some());
        if has_bind_opts || need_protect {
            let domain = match bind_addr {
                SocketAddr::V4(_) => socket2::Domain::IPV4,
                SocketAddr::V6(_) => socket2::Domain::IPV6,
            };
            let socket =
                socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
            socket.set_nonblocking(true)?;
            if has_bind_opts {
                apply_unix_outbound_opts(
                    &socket,
                    bind_addr.is_ipv6(),
                    if_name_opt,
                    routing_mark_opt,
                );
            }
            if need_protect {
                protect_socket(&socket)?;
            }
            socket.bind(&bind_addr.into())?;
            let std_sock: std::net::UdpSocket = socket.into();
            return tokio::net::UdpSocket::from_std(std_sock);
        }
    }
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std_sock)
}

/// 物理网卡的 IPv4 地址（出站套接字源地址绑定用）。找不到返回 None（回落通配绑定）。
#[cfg(windows)]
pub fn interface_ipv4(if_idx: u32) -> Option<std::net::Ipv4Addr> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIpAddrTable, MIB_IPADDRTABLE};

    let mut size: u32 = 0;
    unsafe {
        if GetIpAddrTable(std::ptr::null_mut(), &mut size, 0) != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_IPADDRTABLE;
        if GetIpAddrTable(table, &mut size, 0) != 0 {
            return None;
        }
        let t = &*table;
        for i in 0..t.dwNumEntries as usize {
            let row = &*t.table.as_ptr().add(i);
            if row.dwIndex == if_idx {
                let b = row.dwAddr.to_ne_bytes();
                if b == [0, 0, 0, 0] {
                    return None;
                }
                return Some(std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            }
        }
    }
    None
}

/// TCP 套接字绑物理网卡（TUN 防回环）：UNICAST_IF + **显式源地址绑定**。
/// 只设 UNICAST_IF 不 bind 源 IP 时，Windows 的源地址选择仍可能按路由表走
/// （auto-route 下即 TUN 自身），节点/DNS 拨号全部流回自己形成回环。
#[cfg(windows)]
pub fn bind_tcp_socket_to_interface(
    socket: &socket2::Socket,
    addr: SocketAddr,
    if_idx: u32,
) -> std::io::Result<()> {
    bind_socket_to_interface(socket, addr, if_idx)?;
    if let SocketAddr::V4(_) = addr {
        if let Some(ip) = interface_ipv4(if_idx) {
            socket.bind(&SocketAddr::new(std::net::IpAddr::V4(ip), 0).into())?;
        }
    }
    Ok(())
}

/// 绑定物理网卡的 TCP 拨号（TUN 防回环）。未配置绑定索引时退化为普通拨号。
pub async fn connect_tcp_bound(addr: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    connect_tcp_bound_with_opts(addr, None, None).await
}

async fn connect_socket2_tcp(
    socket: socket2::Socket,
    addr: SocketAddr,
) -> std::io::Result<tokio::net::TcpStream> {
    socket.set_nonblocking(true)?;
    match socket.connect(&addr.into()) {
        Ok(()) => {
            let std_stream: std::net::TcpStream = socket.into();
            tokio::net::TcpStream::from_std(std_stream)
        }
        Err(e) if is_connect_in_progress(&e) => {
            let std_stream: std::net::TcpStream = socket.into();
            let tokio_stream = tokio::net::TcpStream::from_std(std_stream)?;
            tokio_stream.writable().await?;
            if let Some(err) = tokio_stream.take_error()? {
                return Err(err);
            }
            Ok(tokio_stream)
        }
        Err(e) => Err(e),
    }
}

#[cfg(windows)]
fn is_connect_in_progress(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(windows_sys::Win32::Networking::WinSock::WSAEWOULDBLOCK)
        || e.kind() == std::io::ErrorKind::WouldBlock
}

#[cfg(unix)]
fn is_connect_in_progress(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == std::io::ErrorKind::WouldBlock
}

/// 带有特定网卡或路由标记覆盖的 TCP 拨号
pub async fn connect_tcp_bound_with_opts(
    addr: SocketAddr,
    if_name_opt: Option<&str>,
    routing_mark_opt: Option<u32>,
) -> std::io::Result<tokio::net::TcpStream> {
    let non_loopback = !addr.ip().is_loopback();
    let need_protect = non_loopback && has_socket_protect();
    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };

    #[cfg(windows)]
    {
        let _ = routing_mark_opt;
        let if_idx_opt = if non_loopback {
            windows_bind_index(if_name_opt)
        } else {
            None
        };
        if if_idx_opt.is_some() || need_protect {
            let socket =
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
            protect_socket(&socket)?;
            if let Some(if_idx) = if_idx_opt {
                bind_tcp_socket_to_interface(&socket, addr, if_idx)?;
            }
            return connect_socket2_tcp(socket, addr).await;
        }
    }
    #[cfg(unix)]
    {
        let has_override = if_name_opt.is_some() || routing_mark_opt.is_some();
        let has_bind_opts = non_loopback
            && (has_override
                || get_routing_mark().is_some()
                || get_bind_interface_name().is_some()
                || get_bind_interface_index().is_some());
        if has_bind_opts || need_protect {
            let socket =
                socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
            if has_bind_opts {
                apply_unix_outbound_opts(&socket, addr.is_ipv6(), if_name_opt, routing_mark_opt);
            }
            if need_protect {
                protect_socket(&socket)?;
            }
            return connect_socket2_tcp(socket, addr).await;
        }
    }
    // Linux TCP_FASTOPEN_CONNECT：出站 connect 后内核尝试把首次写入的数据并入 SYN 包，
    // 高频短连接可省去一个完整 RTT；对不支持 TFO 的服务端内核自动回退普通握手，安全无损。
    // 尽力而为：socket 创建或 setsockopt 失败（老内核/未启用 TFO）落回普通 connect。
    #[cfg(target_os = "linux")]
    {
        if let Ok(socket) = tfo_connect_socket(addr) {
            if need_protect {
                protect_socket(&socket)?;
            }
            return connect_socket2_tcp(socket, addr).await;
        }
    }
    let _ = domain;
    tokio::net::TcpStream::connect(addr).await
}

/// 创建开启 TCP_FASTOPEN_CONNECT 的出站 TCP socket（仅 Linux）
#[cfg(target_os = "linux")]
fn tfo_connect_socket(addr: SocketAddr) -> std::io::Result<socket2::Socket> {
    use std::os::fd::AsRawFd;

    let domain = match addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    let opt: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN_CONNECT,
            &opt as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(socket)
}

#[cfg(windows)]
fn bind_socket_to_interface(
    socket: &socket2::Socket,
    addr: SocketAddr,
    if_idx: u32,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
    };

    let raw = socket.as_raw_socket() as SOCKET;
    let (level, opt, opt_val) = match addr {
        SocketAddr::V4(_) => (
            IPPROTO_IP,
            IP_UNICAST_IF,
            if_idx.to_be(), // big-endian
        ),
        SocketAddr::V6(_) => (
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            if_idx, // host byte order
        ),
    };
    unsafe {
        let ret = setsockopt(
            raw,
            level,
            opt,
            &opt_val as *const _ as *const _,
            std::mem::size_of::<u32>() as i32,
        );
        if ret != 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!("vp-dns 绑定物理网卡 if_idx={if_idx} 失败: {err}");
        }
    }
    Ok(())
}

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::time::timeout;
use vp_common::{Error, Host, Result};

pub use wire::QType;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const CACHE_CAP: usize = 4096;
const MIN_TTL: u32 = 30;
/// 负缓存（权威 NXDOMAIN）存活时长：防不存在域名反复穿透打上游
const NEG_TTL: u32 = 30;
/// 真实 TTL 存储上限
const MAX_TTL: u32 = 86400;
/// RFC 8767 stale-while-revalidate 窗口：缓存过期后该时长内仍可先交付旧值
const STALE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct CacheEntry {
    /// Some = 正缓存答案；None = 负缓存（权威确认域名不存在）
    ips: Option<Arc<Vec<IpAddr>>>,
    at: Instant,
    ttl: u32,
}

/// 上游查询结果：IP 集合 + 答案真实最小 TTL + 权威 NXDOMAIN 标记
#[derive(Debug, Clone)]
struct Resolved {
    ips: Vec<IpAddr>,
    min_ttl: u32,
    nxdomain: bool,
}

#[derive(Default)]
pub struct CacheInner {
    map: HashMap<(String, bool), CacheEntry>,
}

/// 容量水位淘汰：先清理全部过期条目；仍超限则按写入时间裁掉最旧一批。
/// 替代旧版整表 clear()，避免容量触顶时缓存瞬时清空引发上游查询风暴。
fn evict_cache(map: &mut HashMap<(String, bool), CacheEntry>, incoming: usize) {
    if map.len() + incoming <= CACHE_CAP {
        return;
    }
    let now = Instant::now();
    map.retain(|_, e| now.duration_since(e.at) < Duration::from_secs(e.ttl as u64));
    if map.len() + incoming <= CACHE_CAP {
        return;
    }
    let overflow = map.len() + incoming - CACHE_CAP;
    let mut by_at: Vec<((String, bool), Instant)> =
        map.iter().map(|(k, e)| (k.clone(), e.at)).collect();
    by_at.sort_by_key(|(_, at)| *at);
    // 多裁 1/8 余量，避免每次插入都触发淘汰
    let target = (overflow + CACHE_CAP / 8).min(by_at.len());
    for (k, _) in by_at.into_iter().take(target) {
        map.remove(&k);
    }
}

#[derive(Clone)]
pub struct PolicyRule {
    pub trie: vp_rule::domain::DomainTrie,
    pub geosite: Vec<Arc<vp_rule::geosite::CompiledSite>>,
    pub resolver: Arc<Resolver>,
}

#[derive(Clone)]
pub struct CompiledFallbackFilter {
    pub geoip: bool,
    pub geoip_code: String,
    pub geoip_matcher: Option<vp_rule::geoip::GeoIpMatcher>,
    pub ipcidr: vp_rule::ipset::IpIntervalSet,
    pub domain: vp_rule::domain::DomainTrie,
    pub geosite: Vec<Arc<vp_rule::geosite::CompiledSite>>,
}

/// DNS 解析器：多上游，UDP 优先 TCP 兜底；进程内共享缓存；支持 nameserver-policy 分流与 fallback-filter 污染过滤。
type EchCacheEntry = (Option<Arc<Vec<u8>>>, Instant);

pub struct Resolver {
    servers: Vec<ServerAddr>,
    fallbacks: Vec<ServerAddr>,
    policies: Vec<PolicyRule>,
    fallback_filter: Option<CompiledFallbackFilter>,
    hosts: HashMap<String, Vec<IpAddr>>,
    fake_ip: Option<Arc<FakeIpPool>>,
    bootstrap_servers: Vec<SocketAddr>,
    cache: Arc<Mutex<CacheInner>>,
    /// DNS 缓存开关（Clash `dns.disable-cache` / `dns.cache-enabled`）。
    /// 关闭时每次都向上游查询，且不写缓存。
    cache_enabled: bool,
    /// stale-while-revalidate 在途刷新去重集
    refreshing: Arc<Mutex<std::collections::HashSet<(String, bool)>>>,
    /// ECH 配置缓存（域名 → (HTTPS 记录 ech SvcParam 字节, 记录时间)；None=确认无/查询失败）
    ech_cache: Mutex<HashMap<String, EchCacheEntry>>,
    /// 无 nameserver 配置时走系统解析
    pub use_system: bool,
    /// `dns.respect-rules`：DNS 上游连接遵循路由器分流规则（而非直接绑物理网卡直连）
    respect_rules: bool,
    /// 路由器出站拨号器（由上层 vp-app 在 Router 构建完成后注入；(dialer_id, fn)）
    dialer: Arc<std::sync::OnceLock<(u64, DnsDialFn)>>,
}

/// DNS 上游出站复用流（裸 TcpStream 或经 ProxyStream 隧道包装的异步字节流）。
pub trait DnsTransportStream:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static
{
}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static> DnsTransportStream
    for T
{
}
pub type BoxedDnsStream = Box<dyn DnsTransportStream>;

/// DNS 出站拨号回调：用于 `dns.respect-rules: true` 或 `#detour`（如 `https://1.1.1.1/dns-query#PROXY`）
/// 将 DoH / DoT / TCP DNS 连接经由路由器/指定出站（如 PROXY）拨出，防止海外 DNS 直连或泄露。
pub type DnsDialFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<BoxedDnsStream>> + Send>>;
pub type DnsDialFn = Arc<dyn Fn(vp_common::DstAddr, Option<String>) -> DnsDialFuture + Send + Sync>;

static NEXT_DIALER_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

tokio::task_local! {
    static IN_DNS_DIAL: bool;
}

fn in_dns_dial() -> bool {
    IN_DNS_DIAL.try_with(|v| *v).unwrap_or(false)
}

#[derive(Clone)]
struct QueryCtx {
    bootstrap: Vec<SocketAddr>,
    respect_rules: bool,
    dialer: Option<(u64, DnsDialFn)>,
    in_dial: bool,
}

impl QueryCtx {
    fn direct(bootstrap: &[SocketAddr]) -> Self {
        Self {
            bootstrap: bootstrap.to_vec(),
            respect_rules: false,
            dialer: None,
            in_dial: false,
        }
    }
}

#[derive(Debug, Clone)]
struct ServerAddr {
    /// 连接目标主机（IP 或域名；DoH/DoT 域名上游查询时再解析）
    host: String,
    /// IP 直连地址（域名上游为 None）
    addr: Option<SocketAddr>,
    port: u16,
    proto: Proto,
    /// DoH 路径（如 /dns-query）
    path: String,
    /// 跳过证书校验（URL 片段 #insecure）
    skip_verify: bool,
    /// 显式出站分组/节点（URL 片段 #PROXY / #DIRECT 等）
    detour: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Proto {
    Udp,
    Tcp,
    Tls,
    Doh,
}

impl Resolver {
    pub fn new(servers: Vec<String>) -> Self {
        let parsed: Vec<ServerAddr> = servers.iter().filter_map(|s| parse_server(s)).collect();
        let use_system = parsed.is_empty();
        Resolver {
            servers: parsed,
            fallbacks: Vec::new(),
            policies: Vec::new(),
            fallback_filter: None,
            hosts: HashMap::new(),
            fake_ip: None,
            bootstrap_servers: default_bootstrap_servers(),
            cache: Arc::new(Mutex::new(CacheInner::default())),
            cache_enabled: true,
            refreshing: Arc::new(Mutex::new(std::collections::HashSet::new())),
            ech_cache: Mutex::new(std::collections::HashMap::new()),
            use_system,
            respect_rules: false,
            dialer: Arc::new(std::sync::OnceLock::new()),
        }
    }

    pub fn build(
        servers: Vec<String>,
        fallbacks: Vec<String>,
        policies: Vec<PolicyRule>,
        fallback_filter: Option<CompiledFallbackFilter>,
    ) -> Self {
        let parsed_servers: Vec<ServerAddr> =
            servers.iter().filter_map(|s| parse_server(s)).collect();
        let parsed_fallbacks: Vec<ServerAddr> =
            fallbacks.iter().filter_map(|s| parse_server(s)).collect();
        let use_system =
            parsed_servers.is_empty() && parsed_fallbacks.is_empty() && policies.is_empty();
        Resolver {
            servers: parsed_servers,
            fallbacks: parsed_fallbacks,
            policies,
            fallback_filter,
            hosts: HashMap::new(),
            fake_ip: None,
            bootstrap_servers: default_bootstrap_servers(),
            cache: Arc::new(Mutex::new(CacheInner::default())),
            cache_enabled: true,
            refreshing: Arc::new(Mutex::new(std::collections::HashSet::new())),
            ech_cache: Mutex::new(std::collections::HashMap::new()),
            use_system,
            respect_rules: false,
            dialer: Arc::new(std::sync::OnceLock::new()),
        }
    }

    pub fn system() -> Self {
        Resolver {
            servers: Vec::new(),
            fallbacks: Vec::new(),
            policies: Vec::new(),
            fallback_filter: None,
            hosts: HashMap::new(),
            fake_ip: None,
            bootstrap_servers: default_bootstrap_servers(),
            cache: Arc::new(Mutex::new(CacheInner::default())),
            cache_enabled: true,
            refreshing: Arc::new(Mutex::new(std::collections::HashSet::new())),
            ech_cache: Mutex::new(std::collections::HashMap::new()),
            use_system: true,
            respect_rules: false,
            dialer: Arc::new(std::sync::OnceLock::new()),
        }
    }

    /// 配置 DNS 上游连接是否遵循路由规则（`dns.respect-rules`）。
    pub fn with_respect_rules(mut self, enabled: bool) -> Self {
        self.respect_rules = enabled;
        self
    }

    /// 绑定路由器出站拨号器（用于 `respect-rules: true` 或 `#PROXY` 等 `#detour` 片段）。
    pub fn set_dialer(&self, dialer: DnsDialFn) {
        let id = NEXT_DIALER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = self.dialer.set((id, dialer));
    }

    fn query_ctx(&self) -> QueryCtx {
        QueryCtx {
            bootstrap: self.bootstrap_servers.clone(),
            respect_rules: self.respect_rules,
            dialer: self.dialer.get().cloned(),
            in_dial: in_dns_dial(),
        }
    }

    pub fn with_default_nameservers(mut self, servers: Vec<String>) -> Self {
        let mut list = Vec::new();
        for s in servers {
            if let Some(sa) = parse_bootstrap_server(&s) {
                list.push(sa);
            }
        }
        if !list.is_empty() {
            self.bootstrap_servers = list;
        }
        self
    }

    pub fn with_fallbacks(mut self, fallbacks: Vec<String>) -> Self {
        self.fallbacks = fallbacks.iter().filter_map(|s| parse_server(s)).collect();
        self
    }

    pub fn with_policies(mut self, policies: Vec<PolicyRule>) -> Self {
        self.policies = policies;
        self
    }

    pub fn with_fallback_filter(mut self, filter: Option<CompiledFallbackFilter>) -> Self {
        self.fallback_filter = filter;
        self
    }

    pub fn with_hosts(mut self, hosts: HashMap<String, Vec<IpAddr>>) -> Self {
        self.hosts = hosts
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .collect();
        self
    }

    pub fn with_fake_ip(mut self, fake_ip: Option<Arc<FakeIpPool>>) -> Self {
        self.fake_ip = fake_ip;
        self
    }

    /// DNS 缓存总开关；关闭后不读也不写缓存。
    pub fn with_cache_enabled(mut self, enabled: bool) -> Self {
        self.cache_enabled = enabled;
        self
    }

    /// 与另一份解析器共享同一张缓存表（Clash `dns.independent-cache: false`）。
    ///
    /// 默认每个 nameserver-policy 子解析器各自持有缓存（独立缓存）。
    pub fn with_shared_cache(mut self, cache: Arc<Mutex<CacheInner>>) -> Self {
        self.cache = cache;
        self
    }

    /// 当前缓存表的句柄；用于让 policy 子解析器共享主解析器的缓存。
    pub fn cache_arc(&self) -> Arc<Mutex<CacheInner>> {
        self.cache.clone()
    }

    pub fn cache_enabled(&self) -> bool {
        self.cache_enabled
    }

    pub fn fake_ip(&self) -> Option<&Arc<FakeIpPool>> {
        self.fake_ip.as_ref()
    }

    /// 清空全部 DNS 与 ECH 缓存（含 nameserver-policy 子解析器缓存与 DoH/DoT 长连接池）
    pub fn flush_cache(&self) {
        self.cache.lock().unwrap().map.clear();
        self.ech_cache.lock().unwrap().clear();
        for p in &self.policies {
            p.resolver.flush_cache();
        }
        flush_conn_pool();
    }

    /// 查询静态 hosts 表（支持精确匹配与 `+.` / `*.` 通配）
    pub fn lookup_hosts(&self, domain: &str, ipv6: bool) -> Option<Arc<Vec<IpAddr>>> {
        if self.hosts.is_empty() {
            return None;
        }
        let d = domain.trim().to_ascii_lowercase();
        let matched = self.hosts.get(&d).or_else(|| {
            self.hosts.iter().find_map(|(pat, ips)| {
                if let Some(rest) = pat.strip_prefix("+.") {
                    if d == rest || d.ends_with(&format!(".{rest}")) {
                        return Some(ips);
                    }
                } else if let Some(rest) = pat.strip_prefix("*.") {
                    if d.ends_with(&format!(".{rest}")) {
                        return Some(ips);
                    }
                }
                None
            })
        })?;
        let filtered: Vec<IpAddr> = matched
            .iter()
            .copied()
            .filter(|ip| if ipv6 { true } else { ip.is_ipv4() })
            .collect();
        if filtered.is_empty() {
            None
        } else {
            Some(Arc::new(filtered))
        }
    }

    /// 第一个 UDP 上游（DNS 服务器原样转发用）
    pub fn first_udp_server(&self) -> Option<SocketAddr> {
        self.servers
            .iter()
            .find(|s| s.proto == Proto::Udp)
            .and_then(|s| s.addr)
    }

    /// 检查指定域名是否命中专有 nameserver-policy 规则或 fallback-filter 规则
    pub fn has_policy_match(&self, domain: &str) -> bool {
        let d = domain.trim().to_ascii_lowercase();
        let hit_policy = self
            .policies
            .iter()
            .any(|rule| rule.trie.is_match(&d) || rule.geosite.iter().any(|s| s.matches(&d)));
        if hit_policy {
            return true;
        }
        if let Some(ref ff) = self.fallback_filter {
            if (ff.domain.is_match(&d) || ff.geosite.iter().any(|s| s.matches(&d)))
                && !self.fallbacks.is_empty()
            {
                return true;
            }
        }
        false
    }

    /// 解析目标。若传入 IP 属于 Fake-IP 池，自动反查域名并解析真实 IP。
    pub async fn resolve(&self, host: &Host, ipv6: bool) -> Result<Arc<Vec<IpAddr>>> {
        match host {
            Host::Ip(ip) => {
                let rev = self
                    .fake_ip
                    .as_ref()
                    .and_then(|p| p.reverse(*ip))
                    .or_else(|| reverse_fake_ip(*ip));
                if let Some(domain) = rev {
                    return self.resolve_domain(&domain, ipv6).await;
                }
                Ok(Arc::new(vec![*ip]))
            }
            Host::Domain(domain) => self.resolve_domain(domain, ipv6).await,
        }
    }

    pub async fn resolve_domain(&self, domain: &str, ipv6: bool) -> Result<Arc<Vec<IpAddr>>> {
        self.resolve_inner(domain, ipv6, false).await
    }

    /// A TUN query must never fall back to the OS resolver routed through this TUN.
    pub async fn resolve_tun(&self, domain: &str, ipv6: bool) -> Result<Arc<Vec<IpAddr>>> {
        self.resolve_inner(domain, ipv6, true).await
    }

    async fn resolve_inner(&self, domain: &str, ipv6: bool, tun: bool) -> Result<Arc<Vec<IpAddr>>> {
        self.resolve_inner_with_ctx(domain, ipv6, tun, None).await
    }

    async fn resolve_inner_with_ctx(
        &self,
        domain: &str,
        ipv6: bool,
        tun: bool,
        parent_ctx: Option<&QueryCtx>,
    ) -> Result<Arc<Vec<IpAddr>>> {
        let ctx = match parent_ctx {
            Some(p) => QueryCtx {
                bootstrap: if self.bootstrap_servers.is_empty() {
                    p.bootstrap.clone()
                } else {
                    self.bootstrap_servers.clone()
                },
                respect_rules: self.respect_rules || p.respect_rules,
                dialer: self.dialer.get().cloned().or_else(|| p.dialer.clone()),
                in_dial: in_dns_dial() || p.in_dial,
            },
            None => self.query_ctx(),
        };
        if let Some(ips) = self.lookup_hosts(domain, ipv6) {
            return Ok(ips);
        }
        let key = (domain.to_ascii_lowercase(), ipv6);
        // 缓存关闭时既不读也不写：用户的设置是"每次都问上游"。
        if self.cache_enabled {
            let c = self.cache.lock().unwrap();
            if let Some(e) = c.map.get(&key) {
                let age = e.at.elapsed();
                let ttl = Duration::from_secs(e.ttl.max(MIN_TTL) as u64);
                if age < ttl {
                    return match &e.ips {
                        Some(ips) => Ok(ips.clone()),
                        // 负缓存命中：域名确认不存在，直接快速失败防穿透
                        None if tun => Err(Error::DnsCode(3)),
                        None => Err(Error::Dns(format!("域名 {domain} 不存在（负缓存）"))),
                    };
                }
                // RFC 8767 stale-while-revalidate：刚过期（<60s）先交付旧缓存零延迟建连，
                // 同时后台静默刷新；刷新失败保留旧值，下次继续 SWR
                // The background shortcut bypasses policy/filter routing and may call
                // the OS resolver. Revalidate these entries through the full pipeline.
                if !tun
                    && self.policies.is_empty()
                    && self.fallback_filter.is_none()
                    && age < ttl + STALE_WINDOW
                {
                    if let Some(ips) = &e.ips {
                        let stale = ips.clone();
                        self.spawn_stale_refresh(key, domain.to_string(), ipv6);
                        return Ok(stale);
                    }
                }
            }
        }

        // 1. Policy 路由检查：nameserver-policy 优先专有分流
        for rule in &self.policies {
            if rule.trie.is_match(domain) || rule.geosite.iter().any(|s| s.matches(domain)) {
                if let Ok(ips) =
                    Box::pin(
                        rule.resolver
                            .resolve_inner_with_ctx(domain, ipv6, tun, Some(&ctx)),
                    )
                    .await
                {
                    if !ips.is_empty() {
                        self.cache_store(key, ips.clone(), MIN_TTL);
                        return Ok(ips);
                    }
                }
                tracing::debug!("nameserver-policy 解析失败，平滑降级至主 DNS: {domain}");
            }
        }

        let qtype = if ipv6 { QType::Aaaa } else { QType::A };

        // 2. Fallback Filter 专有分流（域名或 geosite 强制 fallback）
        if let Some(ref ff) = self.fallback_filter {
            if (ff.domain.is_match(domain) || ff.geosite.iter().any(|s| s.matches(domain)))
                && !self.fallbacks.is_empty()
            {
                if let Ok(r) = Self::query_servers(&self.fallbacks, domain, qtype, &ctx).await {
                    if !r.ips.is_empty() && !r.nxdomain {
                        let ips = Arc::new(r.ips);
                        self.cache_store(key, ips.clone(), r.min_ttl);
                        return Ok(ips);
                    }
                }
            }
        }

        // 3. 主 DNS 解析
        let primary_res = if tun && self.servers.is_empty() {
            Err(Error::DnsCode(2))
        } else if self.servers.is_empty() {
            Self::system_lookup(domain).await.map(|ips| Resolved {
                ips: ips.to_vec(),
                min_ttl: MIN_TTL,
                nxdomain: false,
            })
        } else {
            Self::query_servers(&self.servers, domain, qtype, &ctx).await
        };

        let mut res_ttl = MIN_TTL;
        let ips = match primary_res {
            Ok(r) if r.nxdomain && r.ips.is_empty() => {
                // 权威 NXDOMAIN：先给 fallback 一次机会，仍不存在则写入负缓存快速失败
                let fb = if !self.fallbacks.is_empty() {
                    Self::query_servers(&self.fallbacks, domain, qtype, &ctx)
                        .await
                        .ok()
                        .filter(|fr| !fr.ips.is_empty() && !fr.nxdomain)
                } else {
                    None
                };
                match fb {
                    Some(fr) => {
                        res_ttl = fr.min_ttl;
                        Arc::new(fr.ips)
                    }
                    None => {
                        self.cache_store_negative(key);
                        if tun {
                            return Err(Error::DnsCode(3));
                        }
                        return Err(Error::Dns(format!("域名 {domain} 不存在 (NXDOMAIN)")));
                    }
                }
            }
            Ok(r) => {
                res_ttl = r.min_ttl;
                let ips = Arc::new(r.ips);
                // 4. 污染检测（CIDR 污染网段 / 非 CN GeoIP 污染剔除）
                let mut poisoned = false;
                if let Some(ref ff) = self.fallback_filter {
                    for ip in ips.iter() {
                        // (1) IP-CIDR 污染库拦截（如 240.0.0.0/4、127.0.0.1、0.0.0.0/8 等）
                        if ff.ipcidr.contains(*ip) {
                            poisoned = true;
                            break;
                        }
                        // (2) GeoIP 国内归属检查
                        if ff.geoip {
                            if let Some(ref matcher) = ff.geoip_matcher {
                                if !matcher.matches(*ip) {
                                    poisoned = true;
                                    break;
                                }
                            }
                        }
                    }
                }

                if poisoned && !self.fallbacks.is_empty() {
                    tracing::info!(
                        "域名 {domain} 命中 fallback-filter 污染过滤，切换至 fallback 上游"
                    );
                    match Self::query_servers(&self.fallbacks, domain, qtype, &ctx).await {
                        Ok(f) if !f.ips.is_empty() && !f.nxdomain => {
                            res_ttl = f.min_ttl;
                            Arc::new(f.ips)
                        }
                        _ => ips,
                    }
                } else {
                    ips
                }
            }
            Err(e) => {
                if !self.fallbacks.is_empty() {
                    match Self::query_servers(&self.fallbacks, domain, qtype, &ctx).await {
                        Ok(f) if !f.ips.is_empty() && !f.nxdomain => {
                            res_ttl = f.min_ttl;
                            Arc::new(f.ips)
                        }
                        _ => {
                            if tun {
                                return Err(e);
                            }
                            // 主 DNS 与 fallback 均未查得有效 IP，平滑降级系统解析
                            if let Ok(sys_ips) = Self::system_lookup(domain).await {
                                if !sys_ips.is_empty() {
                                    sys_ips
                                } else {
                                    return Err(e);
                                }
                            } else {
                                return Err(e);
                            }
                        }
                    }
                } else if tun {
                    return Err(e);
                } else if let Ok(sys_ips) = Self::system_lookup(domain).await {
                    if !sys_ips.is_empty() {
                        sys_ips
                    } else {
                        return Err(e);
                    }
                } else {
                    return Err(e);
                }
            }
        };

        self.cache_store(key, ips.clone(), res_ttl);
        Ok(ips)
    }

    /// 专供代理节点域名直连解析：优先静态 hosts、内存缓存与快速纯 UDP bootstrap DNS（default-nameserver），
    /// 绝不走外层 DoH / TLS 握手，消除单节点测速与拨号中的 TLS 加解密风暴与延迟
    pub async fn resolve_node_domain(&self, domain: &str, ipv6: bool) -> Result<Arc<Vec<IpAddr>>> {
        if let Some(ips) = self.lookup_hosts(domain, ipv6) {
            return Ok(ips);
        }
        let key = (domain.to_ascii_lowercase(), ipv6);
        if self.cache_enabled {
            let c = self.cache.lock().unwrap();
            if let Some(e) = c.map.get(&key) {
                if e.at.elapsed() < Duration::from_secs(e.ttl.max(MIN_TTL) as u64) {
                    return match &e.ips {
                        Some(ips) => Ok(ips.clone()),
                        None => Err(Error::Dns(format!("节点域名 {domain} 不存在（负缓存）"))),
                    };
                }
            }
        }
        fn is_fake_ip(ip: IpAddr, local_pool: Option<&FakeIpPool>) -> bool {
            matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                || local_pool.is_some_and(|pool| pool.contains(ip))
                || get_global_fake_ip_pool().is_some_and(|pool| pool.contains(ip))
        }

        let qtype = if ipv6 { QType::Aaaa } else { QType::A };
        // 优先使用纯 UDP bootstrap_servers (default-nameserver: 223.5.5.5 / 119.29.29.29 等)
        if !self.bootstrap_servers.is_empty() {
            let udp_servers: Vec<ServerAddr> = self
                .bootstrap_servers
                .iter()
                .map(|&sa| ServerAddr {
                    host: sa.ip().to_string(),
                    addr: Some(sa),
                    port: sa.port(),
                    proto: Proto::Udp,
                    path: String::new(),
                    skip_verify: false,
                    detour: None,
                })
                .collect();
            if let Ok(r) =
                Self::query_servers(&udp_servers, domain, qtype, &QueryCtx::direct(&[])).await
            {
                if !r.ips.is_empty() {
                    let ips = Arc::new(r.ips);
                    self.cache_store(key, ips.clone(), r.min_ttl);
                    return Ok(ips);
                }
            }
        }
        // 次选配置里直连的纯 UDP nameserver（免除调用方未填 default-nameserver 时直接退回系统解析）
        let direct_udp_servers: Vec<ServerAddr> = self
            .servers
            .iter()
            .filter(|s| s.proto == Proto::Udp && s.addr.is_some() && s.detour.is_none())
            .cloned()
            .collect();
        if !direct_udp_servers.is_empty()
            && let Ok(r) =
                Self::query_servers(&direct_udp_servers, domain, qtype, &QueryCtx::direct(&[]))
                    .await
            && !r.ips.is_empty()
        {
            let ips = Arc::new(r.ips);
            self.cache_store(key, ips.clone(), r.min_ttl);
            return Ok(ips);
        }
        // 降级使用系统快速并发解析：过滤 Fake-IP 并按请求的地址族筛选，避免 `(domain, true)` 缓存混入 IPv4
        let raw_ips = Self::system_lookup(domain).await?;
        let real_ips: Vec<IpAddr> = raw_ips
            .iter()
            .copied()
            .filter(|&ip| {
                !is_fake_ip(ip, self.fake_ip.as_deref())
                    && if ipv6 { ip.is_ipv6() } else { ip.is_ipv4() }
            })
            .collect();
        if !real_ips.is_empty() {
            let ips = Arc::new(real_ips);
            self.cache_store(key, ips.clone(), MIN_TTL);
            return Ok(ips);
        }
        if raw_ips
            .iter()
            .any(|&ip| is_fake_ip(ip, self.fake_ip.as_deref()))
        {
            return Err(Error::Dns(format!(
                "节点域名 {domain} 系统解析仅返回 Fake-IP（疑似开启了 TUN，请检查上游 UDP DNS 连通性）"
            )));
        }
        Err(Error::Dns(format!("节点域名 {domain} 未解析到有效 IP")))
    }

    fn cache_store(&self, key: (String, bool), ips: Arc<Vec<IpAddr>>, ttl: u32) {
        if !self.cache_enabled {
            return;
        }
        let mut c = self.cache.lock().unwrap();
        evict_cache(&mut c.map, 1);
        // 存储上游真实 TTL（钳制在 [MIN_TTL, MAX_TTL] 区间）
        c.map.insert(
            key,
            CacheEntry {
                ips: Some(ips),
                at: Instant::now(),
                ttl: ttl.clamp(MIN_TTL, MAX_TTL),
            },
        );
    }

    /// 负缓存：权威 NXDOMAIN 写入，短 TTL 内同域名查询直接快速失败
    fn cache_store_negative(&self, key: (String, bool)) {
        if !self.cache_enabled {
            return;
        }
        let mut c = self.cache.lock().unwrap();
        evict_cache(&mut c.map, 1);
        c.map.insert(
            key,
            CacheEntry {
                ips: None,
                at: Instant::now(),
                ttl: NEG_TTL,
            },
        );
    }

    /// RFC 8767 后台静默刷新：仅由 stale-while-revalidate 命中路径触发，
    /// 在途去重（同域名并发请求只刷一次）；失败保留旧 stale 值供下次继续兜底
    fn spawn_stale_refresh(&self, key: (String, bool), domain: String, ipv6: bool) {
        {
            let mut r = self.refreshing.lock().unwrap();
            if !r.insert(key.clone()) {
                return; // 已有在途刷新
            }
        }
        let key_for_remove = key.clone();
        let servers = self.servers.clone();
        let fallbacks = self.fallbacks.clone();
        let ctx = self.query_ctx();
        let cache = self.cache.clone();
        let refreshing = self.refreshing.clone();
        // 全部捕获为 'static 克隆，不持有 &self；查询走关联函数
        tokio::spawn(async move {
            let qtype = if ipv6 { QType::Aaaa } else { QType::A };
            let mut resolved: Option<(Vec<IpAddr>, u32)> = None;
            if !servers.is_empty() {
                if let Ok(r) = Self::query_servers(&servers, &domain, qtype, &ctx).await {
                    if !r.ips.is_empty() && !r.nxdomain {
                        resolved = Some((r.ips, r.min_ttl));
                    }
                }
            }
            if resolved.is_none() && !fallbacks.is_empty() {
                if let Ok(r) = Self::query_servers(&fallbacks, &domain, qtype, &ctx).await {
                    if !r.ips.is_empty() && !r.nxdomain {
                        resolved = Some((r.ips, r.min_ttl));
                    }
                }
            }
            if resolved.is_none() {
                if let Ok(ips) = Self::system_lookup(&domain).await {
                    if !ips.is_empty() {
                        resolved = Some((ips.to_vec(), MIN_TTL));
                    }
                }
            }
            if let Some((ips, ttl)) = resolved {
                let mut c = cache.lock().unwrap();
                evict_cache(&mut c.map, 1);
                c.map.insert(
                    key,
                    CacheEntry {
                        ips: Some(Arc::new(ips)),
                        at: Instant::now(),
                        ttl: ttl.clamp(MIN_TTL, MAX_TTL),
                    },
                );
            }
            refreshing.lock().unwrap().remove(&key_for_remove);
        });
    }

    /// 查询域名的 HTTPS(type65) 记录，取 ech SvcParam（ECHConfigList 原始字节）。
    /// 结果缓存（None 也缓存，避免对不支持域名反复查询）。ECH 连接前调用，低频路径。
    pub async fn query_https_ech(&self, domain: &str) -> Option<Arc<Vec<u8>>> {
        let key = domain.trim_end_matches('.').to_ascii_lowercase();
        if let Some((hit, at)) = self.ech_cache.lock().unwrap().get(&key) {
            let ttl = if hit.is_some() {
                Duration::from_secs(600)
            } else {
                Duration::from_secs(120)
            };
            if at.elapsed() < ttl {
                return hit.clone();
            }
        }
        let servers: &[ServerAddr] = if self.servers.is_empty() {
            &self.fallbacks
        } else {
            &self.servers
        };
        let mut found: Option<Arc<Vec<u8>>> = None;
        let ctx = self.query_ctx();
        for server in servers {
            let mut current = key.clone();
            for _ in 0..4 {
                let Ok(msg) = query_server_raw(server, &current, QType::Https, &ctx).await else {
                    break;
                };
                if msg.rcode != 0 {
                    break;
                }
                if let Some(ech) = wire::extract_ech_config(&msg) {
                    found = Some(Arc::new(ech));
                    break;
                }
                match wire::extract_cname(&msg) {
                    // 递归上游通常直接给出最终 HTTPS 记录；无则跟随一次 CNAME
                    Some(cname) if cname != current => current = cname,
                    _ => break,
                }
            }
            if found.is_some() {
                break;
            }
        }
        tracing::debug!(
            "HTTPS 记录 ECH 配置 {key}: {}",
            found.as_ref().map_or("无（ECH 不可用）", |_| "已获取")
        );
        let mut c = self.ech_cache.lock().unwrap();
        if c.len() >= 1024 {
            c.clear();
        }
        c.insert(key, (found.clone(), Instant::now()));
        found
    }

    async fn query_servers(
        servers: &[ServerAddr],
        domain: &str,
        qtype: QType,
        ctx: &QueryCtx,
    ) -> Result<Resolved> {
        if servers.is_empty() {
            return Err(Error::Dns("无可用 DNS 服务器".into()));
        }
        if servers.len() == 1 {
            return match query_server(&servers[0], domain, qtype, ctx).await {
                Ok(r) if !r.ips.is_empty() || r.nxdomain => Ok(r),
                Ok(_) => Err(Error::DnsCode(0)),
                Err(e) => Err(e),
            };
        }

        // 并发查询全部上游，取各上游答案的并集（保持配置顺序去重）。
        // 显式透传 IN_DNS_DIAL：tokio::task_local! 不会跨 JoinSet::spawn 自动继承，
        // 若丢失会导致多上游场景下（如 nameserver-policy 含域名 DoH + WireGuard 本地解析）触发指数级递归拨号风暴。
        let in_dial = in_dns_dial() || ctx.in_dial;
        let mut set = tokio::task::JoinSet::new();
        for (idx, server) in servers.iter().enumerate() {
            let server = server.clone();
            let domain = domain.to_string();
            let ctx = ctx.clone();
            set.spawn(async move {
                let fut = query_server(&server, &domain, qtype, &ctx);
                let res = if in_dial {
                    IN_DNS_DIAL.scope(true, fut).await
                } else {
                    fut.await
                };
                (idx, res)
            });
        }

        let mut merged: Vec<(usize, Resolved)> = Vec::new();
        let mut last_err = None;
        let mut hedge_deadline: Option<tokio::time::Instant> = None;
        loop {
            let next_res = match hedge_deadline {
                Some(deadline) => {
                    tokio::select! {
                        res = set.join_next() => res,
                        _ = tokio::time::sleep_until(deadline) => break,
                    }
                }
                None => set.join_next().await,
            };
            let Some(res) = next_res else {
                break;
            };
            match res {
                Ok((idx, Ok(r))) if !r.ips.is_empty() => {
                    if merged.is_empty() {
                        hedge_deadline = Some(
                            tokio::time::Instant::now() + std::time::Duration::from_millis(150),
                        );
                    }
                    merged.push((idx, r));
                }
                Ok((_, Ok(r))) if r.nxdomain => last_err = Some(Error::DnsCode(3)),
                Ok((_, Ok(_))) => last_err = Some(Error::DnsCode(0)),
                Ok((_, Err(e))) => last_err = Some(e),
                Err(e) => last_err = Some(Error::Dns(format!("DNS 任务失败: {e}"))),
            }
        }
        set.abort_all();
        if merged.is_empty() {
            return Err(last_err.unwrap_or_else(|| Error::Dns("全部 DNS 服务器查询失败".into())));
        }
        merged.sort_by_key(|(idx, _)| *idx);
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        let mut min_ttl = u32::MAX;
        for (_, r) in merged {
            for ip in r.ips {
                if seen.insert(ip) {
                    out.push(ip);
                }
            }
            min_ttl = min_ttl.min(r.min_ttl);
        }
        Ok(Resolved {
            ips: out,
            min_ttl: if min_ttl == u32::MAX {
                MIN_TTL
            } else {
                min_ttl
            },
            nxdomain: false,
        })
    }

    async fn system_lookup(domain: &str) -> Result<Arc<Vec<IpAddr>>> {
        let d = domain.to_string();
        let addrs = tokio::task::spawn_blocking(move || {
            use std::net::ToSocketAddrs;
            (d.as_str(), 0u16).to_socket_addrs()
        })
        .await
        .map_err(|e| Error::Dns(format!("解析任务失败: {e}")))?
        .map_err(|e| Error::Dns(format!("系统解析 {domain} 失败: {e}")))?;
        let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
        if ips.is_empty() {
            return Err(Error::Dns(format!("域名 {domain} 解析为空")));
        }
        Ok(Arc::new(ips))
    }
}

fn parse_server(s: &str) -> Option<ServerAddr> {
    // 片段参数：支持 `#insecure`、`#PROXY`（或组合 `#PROXY#insecure` / `#PROXY&insecure`）
    let mut skip_verify = false;
    let mut detour: Option<String> = None;
    let s = match s.split_once('#') {
        Some((base, frag)) => {
            for tok in frag
                .split(['#', '&', ','])
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                if tok.eq_ignore_ascii_case("insecure") {
                    skip_verify = true;
                } else {
                    detour = Some(tok.to_string());
                }
            }
            base
        }
        None => s,
    };
    let (proto_str, rest) = match s.split_once("://") {
        Some((p, h)) => (p, h),
        None => ("udp", s),
    };
    // DoH：完整 URL 形式（host[:port][/path]）
    if proto_str == "https" {
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, "/dns-query".to_string()),
        };
        let (host, port) = split_host_port(hostport, 443)?;
        let addr = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port));
        return Some(ServerAddr {
            host,
            addr,
            port,
            proto: Proto::Doh,
            path,
            skip_verify,
            detour,
        });
    }
    let (host, port) = split_host_port(rest, if proto_str == "tls" { 853 } else { 53 })?;
    if proto_str == "tls" {
        let ip_opt: Option<IpAddr> = host.parse().ok();
        return Some(ServerAddr {
            host: host.clone(),
            addr: ip_opt.map(|ip| SocketAddr::new(ip, port)),
            port,
            proto: Proto::Tls,
            path: String::new(),
            skip_verify,
            detour,
        });
    }
    let ip: IpAddr = host.parse().ok()?;
    let proto = match proto_str {
        "tcp" => Proto::Tcp,
        "udp" => Proto::Udp,
        _ => return None,
    };
    Some(ServerAddr {
        host: host.clone(),
        addr: Some(SocketAddr::new(ip, port)),
        port,
        proto,
        path: String::new(),
        skip_verify,
        detour,
    })
}

fn default_bootstrap_servers() -> Vec<SocketAddr> {
    vec![
        "223.5.5.5:53".parse().unwrap(),
        "119.29.29.29:53".parse().unwrap(),
        "1.1.1.1:53".parse().unwrap(),
        "8.8.8.8:53".parse().unwrap(),
    ]
}

fn parse_bootstrap_server(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}

async fn resolve_bootstrap(
    host: &str,
    port: u16,
    bootstrap_servers: &[SocketAddr],
) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    for bs in bootstrap_servers {
        if let Ok(msg) = query_udp(*bs, host, QType::A).await {
            let ips = wire::extract_ips(&msg, QType::A.code());
            if let Some((ip, _)) = ips.first() {
                return Ok(SocketAddr::new(*ip, port));
            }
        }
    }
    for bs in bootstrap_servers {
        if let Ok(msg) = query_udp(*bs, host, QType::Aaaa).await {
            let ips = wire::extract_ips(&msg, QType::Aaaa.code());
            if let Some((ip, _)) = ips.first() {
                return Ok(SocketAddr::new(*ip, port));
            }
        }
    }
    let h = host.to_string();
    let mut addrs = tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs;
        (h.as_str(), port).to_socket_addrs()
    })
    .await
    .map_err(|e| Error::Dns(format!("Bootstrap DNS 任务失败: {e}")))?
    .map_err(|e| Error::Dns(format!("Bootstrap 解析 {host} 失败: {e}")))?;

    if let Some(a) = addrs.next() {
        return Ok(a);
    }
    Err(Error::Dns(format!("无法解析上游服务器域名: {host}")))
}

/// "host:port" → (host, port)；无端口用 default（兼容 `[::1]` / `[::1]:443` 与裸 IPv6 字面量）
fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        if ip_str.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some((ip_str.to_string(), default_port));
        }
        let port_str = after.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        return Some((ip_str.to_string(), port_str.parse().ok()?));
    }
    if s.parse::<IpAddr>().is_ok() {
        return Some((s.to_string(), default_port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            Some((h.to_string(), p.parse().ok()?))
        }
        _ => Some((s.to_string(), default_port)),
    }
}

pub fn compile_nameserver_policy(
    policy: &std::collections::HashMap<String, serde_yaml::Value>,
    geosite_db: Option<&vp_rule::geosite::GeoSiteDb>,
) -> Vec<PolicyRule> {
    compile_nameserver_policy_with(policy, geosite_db, None, true)
}

/// 带缓存策略的 nameserver-policy 编译。
///
/// - `shared_cache`：`Some` 时所有 policy 子解析器共用这张缓存表
///   （Clash `dns.independent-cache: false`）；`None` 时各自独立。
/// - `cache_enabled`：缓存总开关，关闭后子解析器同样不读不写缓存。
pub fn compile_nameserver_policy_with(
    policy: &std::collections::HashMap<String, serde_yaml::Value>,
    geosite_db: Option<&vp_rule::geosite::GeoSiteDb>,
    shared_cache: Option<Arc<Mutex<CacheInner>>>,
    cache_enabled: bool,
) -> Vec<PolicyRule> {
    let mut rules = Vec::new();
    for (key, val) in policy {
        let server_strs: Vec<String> = match val {
            serde_yaml::Value::String(s) => vec![s.clone()],
            serde_yaml::Value::Sequence(seq) => seq
                .iter()
                .filter_map(|v| match v {
                    serde_yaml::Value::String(s) => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            _ => continue,
        };
        if server_strs.is_empty() {
            continue;
        }
        let mut resolver = Resolver::new(server_strs).with_cache_enabled(cache_enabled);
        if let Some(cache) = &shared_cache {
            resolver = resolver.with_shared_cache(cache.clone());
        }
        let resolver = Arc::new(resolver);
        let mut trie = vp_rule::domain::DomainTrie::new();
        let mut geosite_list = Vec::new();

        for part in key.split(',') {
            let part = part.trim();
            if let Some(tag) = part.strip_prefix("geosite:") {
                if let Some(db) = geosite_db {
                    if let Some(compiled) = db.compile(tag) {
                        geosite_list.push(compiled);
                    }
                }
            } else {
                let clean = part
                    .trim_start_matches('+')
                    .trim_start_matches('*')
                    .trim_start_matches('.');
                trie.insert_suffix_all(clean);
            }
        }
        rules.push(PolicyRule {
            trie,
            geosite: geosite_list,
            resolver,
        });
    }
    rules
}

pub fn compile_fallback_filter(
    cfg: &vp_config::FallbackFilterConfig,
    geosite_db: Option<&vp_rule::geosite::GeoSiteDb>,
    geoip_db: Option<&vp_rule::geoip::GeoIpDb>,
) -> CompiledFallbackFilter {
    let mut ip_builder = vp_rule::ipset::IpIntervalSetBuilder::new();
    for cidr in &cfg.ipcidr {
        let _ = ip_builder.insert_cidr(cidr);
    }
    let ipcidr = ip_builder.build();

    let mut domain_trie = vp_rule::domain::DomainTrie::new();
    for d in &cfg.domain {
        let clean = d
            .trim_start_matches('+')
            .trim_start_matches('*')
            .trim_start_matches('.');
        domain_trie.insert_suffix_all(clean);
    }

    let mut geosite_list = Vec::new();
    if let Some(db) = geosite_db {
        for tag in &cfg.geosite {
            if let Some(compiled) = db.compile(tag) {
                geosite_list.push(compiled);
            }
        }
    }

    let geoip_matcher = if cfg.geoip && !cfg.geoip_code.is_empty() {
        geoip_db.and_then(|db| db.matcher(cfg.geoip_code.clone()))
    } else {
        None
    };

    CompiledFallbackFilter {
        geoip: cfg.geoip,
        geoip_code: cfg.geoip_code.clone(),
        geoip_matcher,
        ipcidr,
        domain: domain_trie,
        geosite: geosite_list,
    }
}

async fn query_server(
    server: &ServerAddr,
    domain: &str,
    qtype: QType,
    ctx: &QueryCtx,
) -> Result<Resolved> {
    let mut current_domain = domain.to_string();
    let mut hops = 0;
    loop {
        let msg = query_server_raw(server, &current_domain, qtype, ctx).await?;
        if msg.rcode == 3 {
            // 权威 NXDOMAIN：域名确认不存在，供上层负缓存
            return Ok(Resolved {
                ips: Vec::new(),
                min_ttl: NEG_TTL,
                nxdomain: true,
            });
        }
        if msg.rcode != 0 {
            return Err(Error::DnsCode(msg.rcode as u8));
        }
        let ips = wire::extract_ips(&msg, qtype.code());
        if !ips.is_empty() {
            let mut out = Vec::with_capacity(ips.len());
            let mut min_ttl = u32::MAX;
            for (ip, ttl) in ips {
                min_ttl = min_ttl.min(ttl);
                out.push(ip);
            }
            return Ok(Resolved {
                ips: out,
                min_ttl: if min_ttl == u32::MAX {
                    MIN_TTL
                } else {
                    min_ttl
                },
                nxdomain: false,
            });
        }
        // 如果应答中只有 CNAME 且没有目标 IP，继续递归跟踪 CNAME
        if let Some(cname) = wire::extract_cname(&msg) {
            hops += 1;
            if hops > 8 {
                return Err(Error::Dns(format!("CNAME 跳转过深: {domain} -> {cname}")));
            }
            current_domain = cname;
            continue;
        }
        return Ok(Resolved {
            ips: Vec::new(),
            min_ttl: MIN_TTL,
            nxdomain: false,
        });
    }
}

/// 单次查询（未跟随 CNAME 的原始应答；供 HTTPS/ECH 等非 IP 记录复用）
async fn query_server_raw(
    server: &ServerAddr,
    current_domain: &str,
    qtype: QType,
    ctx: &QueryCtx,
) -> Result<wire::Message> {
    match server.proto {
        Proto::Udp => query_udp(server.addr.expect("udp 必为 IP"), current_domain, qtype).await,
        Proto::Tcp => query_tcp(server, current_domain, qtype, ctx).await,
        Proto::Tls => query_tls(server, current_domain, qtype, ctx).await,
        Proto::Doh => with_timeout(query_doh(server, current_domain, qtype, ctx)).await,
    }
}

/// 超时包装：Elapsed → io::TimedOut
async fn with_timeout<T, E, F>(f: F) -> Result<T>
where
    E: Into<Error>,
    F: std::future::Future<Output = std::result::Result<T, E>>,
{
    match timeout(QUERY_TIMEOUT, f).await {
        Ok(r) => r.map_err(Into::into),
        Err(_) => Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "dns query timeout",
        ))),
    }
}

fn query_id() -> u16 {
    let mut b = [0u8; 2];
    vp_common::rand_bytes(&mut b);
    u16::from_be_bytes(b)
}

async fn query_udp(addr: SocketAddr, domain: &str, qtype: QType) -> Result<wire::Message> {
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = create_udp_socket(bind)?;
    sock.connect(addr).await?;
    let id = query_id();
    let q = wire::build_query(id, domain, qtype);
    sock.send(&q).await?;
    let mut buf = vec![0u8; 1500];
    let n = with_timeout(sock.recv(&mut buf)).await?;
    wire::parse_response(&buf[..n]).ok_or(Error::Proto("DNS 响应解析失败"))
}

/// 根据 `respect-rules` 与 `#detour` 决定直连物理网卡还是经由路由器出站拨号。
/// 返回 `(底层字节流, ServerName 回退 IP)`；显式 `#detour` 的域名上游交由远端出站解析。
async fn dial_dns_tcp(server: &ServerAddr, ctx: &QueryCtx) -> Result<(BoxedDnsStream, IpAddr)> {
    let in_dial = in_dns_dial() || ctx.in_dial;
    if in_dial && server.detour.is_some() {
        return Err(Error::Dns(
            "DNS 拨号重入：跳过需经代理的 #detour 上游".into(),
        ));
    }
    let use_dialer =
        !in_dial && ctx.dialer.is_some() && (server.detour.is_some() || ctx.respect_rules);
    if use_dialer {
        if let Some((_, ref dial)) = ctx.dialer {
            if server.detour.is_some()
                && server.addr.is_none()
                && server.host.parse::<IpAddr>().is_err()
            {
                let dst = vp_common::DstAddr::new(server.host.clone(), server.port);
                let stream =
                    with_timeout(IN_DNS_DIAL.scope(true, dial(dst, server.detour.clone()))).await?;
                return Ok((stream, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)));
            }
            let addr = match server.addr {
                Some(a) => a,
                None => resolve_bootstrap(&server.host, server.port, &ctx.bootstrap).await?,
            };
            let dst = vp_common::DstAddr::ip(addr.ip(), server.port);
            let stream =
                with_timeout(IN_DNS_DIAL.scope(true, dial(dst, server.detour.clone()))).await?;
            return Ok((stream, addr.ip()));
        }
    }
    let addr = match server.addr {
        Some(a) => a,
        None => resolve_bootstrap(&server.host, server.port, &ctx.bootstrap).await?,
    };
    let tcp = with_timeout(connect_tcp_bound(addr)).await?;
    Ok((Box::new(tcp) as BoxedDnsStream, addr.ip()))
}

fn pool_dial_tag(server: &ServerAddr, ctx: &QueryCtx) -> String {
    if !(in_dns_dial() || ctx.in_dial) && (server.detour.is_some() || ctx.respect_rules) {
        if let Some((dialer_id, _)) = &ctx.dialer {
            return match &server.detour {
                Some(d) => format!("d{dialer_id}:{d}"),
                None => format!("r{dialer_id}"),
            };
        }
    }
    "direct".to_string()
}

/// 清空 DoH/DoT 长连接池（如热重载或策略组手动切节点后调用，避免复用旧节点的代理隧道）
pub fn flush_conn_pool() {
    if let Some(m) = CONN_POOL.get() {
        m.lock().unwrap().clear();
    }
}

async fn query_tcp(
    server: &ServerAddr,
    domain: &str,
    qtype: QType,
    ctx: &QueryCtx,
) -> Result<wire::Message> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // 跨平台统一走出站网卡绑定拨号或路由器拨号，杜绝回环及直连泄露
    let (mut stream, _) = dial_dns_tcp(server, ctx).await?;
    let id = query_id();
    let q = wire::build_query(id, domain, qtype);
    let mut framed = Vec::with_capacity(q.len() + 2);
    framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
    framed.extend_from_slice(&q);
    stream.write_all(&framed).await?;
    let mut len_buf = [0u8; 2];
    with_timeout(stream.read_exact(&mut len_buf)).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    with_timeout(stream.read_exact(&mut resp)).await?;
    wire::parse_response(&resp).ok_or(Error::Proto("DNS 响应解析失败"))
}

/// DoH/DoT 共用 TLS 流类型
type DnsTlsStream = tokio_rustls::client::TlsStream<BoxedDnsStream>;

// ---------------------------------------------------------------------------
// DoH/DoT 长连接池：按 endpoint 复用 TLS 会话，消除每查询一次完整 TCP+TLS 握手
// ---------------------------------------------------------------------------

/// 空闲连接存活时长（超过即丢弃，交由服务端/内核自然回收）
const POOL_IDLE_TTL: Duration = Duration::from_secs(120);
/// 单 endpoint 最大空闲连接数
const POOL_MAX_IDLE: usize = 4;

type PoolMap = HashMap<String, Vec<(DnsTlsStream, Instant)>>;

static CONN_POOL: std::sync::OnceLock<Mutex<PoolMap>> = std::sync::OnceLock::new();

/// 从池中取出一条未过期的空闲连接
fn pool_take(key: &str) -> Option<DnsTlsStream> {
    let mut m = CONN_POOL.get_or_init(Default::default).lock().unwrap();
    let now = Instant::now();
    let vec = m.get_mut(key)?;
    while let Some((stream, at)) = vec.pop() {
        if now.duration_since(at) < POOL_IDLE_TTL {
            return Some(stream);
        }
        // 过期连接直接丢弃（Drop 即关闭底层 TLS/TCP）
    }
    None
}

/// 归还连接入池（超限直接丢弃）
fn pool_put(key: &str, stream: DnsTlsStream) {
    let mut m = CONN_POOL.get_or_init(Default::default).lock().unwrap();
    let vec = m.entry(key.to_string()).or_default();
    if vec.len() >= POOL_MAX_IDLE {
        return;
    }
    vec.push((stream, Instant::now()));
}

/// DoT（RFC 7858）：TLS 上的 DNS，2 字节长度前缀帧。
/// 长连接池复用：消除每查询一次完整 TCP+TLS 握手的延迟与 CPU 开销。
async fn query_tls(
    server: &ServerAddr,
    domain: &str,
    qtype: QType,
    ctx: &QueryCtx,
) -> Result<wire::Message> {
    let dial_tag = pool_dial_tag(server, ctx);
    let key = format!("dot|{dial_tag}|{}|{}", server.host, server.port);
    // 复用空闲长连接；若服务端已静默回收（写入/读取失败）则落回新拨重试
    if let Some(mut tls) = pool_take(&key) {
        match dot_query_on(&mut tls, domain, qtype).await {
            Ok(msg) => {
                pool_put(&key, tls);
                return Ok(msg);
            }
            Err(_) => drop(tls),
        }
    }
    let mut tls = dial_dot(server, ctx).await?;
    let msg = dot_query_on(&mut tls, domain, qtype).await?;
    pool_put(&key, tls);
    Ok(msg)
}

async fn dial_dot(server: &ServerAddr, ctx: &QueryCtx) -> Result<DnsTlsStream> {
    let connector = webpki_connector(server.skip_verify);
    let (stream, fallback_ip) = dial_dns_tcp(server, ctx).await?;
    let sni = server_name(&server.host, fallback_ip)?;
    with_timeout(connector.connect(sni, stream)).await
}

/// 在已建立的 DoT 长连接上执行单次查询（长度前缀帧，逐帧精确消费，天然可复用）
async fn dot_query_on(tls: &mut DnsTlsStream, domain: &str, qtype: QType) -> Result<wire::Message> {
    use tokio::io::AsyncWriteExt;

    let id = query_id();
    let q = wire::build_query(id, domain, qtype);
    let mut framed = Vec::with_capacity(q.len() + 2);
    framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
    framed.extend_from_slice(&q);
    with_timeout(tls.write_all(&framed)).await?;
    let mut len_buf = [0u8; 2];
    with_timeout(stream_read_exact(tls, &mut len_buf)).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    with_timeout(stream_read_exact(tls, &mut resp)).await?;
    wire::parse_response(&resp).ok_or(Error::Proto("DoT 响应解析失败"))
}

/// webpki 根证书连接器（DoT/DoH 共用）；skip=true 容忍自签
fn webpki_connector(skip_verify: bool) -> tokio_rustls::TlsConnector {
    static VERIFY: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    static NO_VERIFY: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    if skip_verify {
        NO_VERIFY
            .get_or_init(|| build_webpki_connector(true))
            .clone()
    } else {
        VERIFY.get_or_init(|| build_webpki_connector(false)).clone()
    }
}

fn build_webpki_connector(skip_verify: bool) -> tokio_rustls::TlsConnector {
    use tokio_rustls::rustls::client::danger::{
        HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
    };

    use std::sync::Arc;
    use tokio_rustls::rustls::DigitallySignedStruct;
    use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use tokio_rustls::{TlsConnector, rustls::ClientConfig};

    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    if skip_verify {
        #[derive(Debug)]
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName<'_>,
                _ocsp: &[u8],
                _now: UnixTime,
            ) -> std::result::Result<ServerCertVerified, tokio_rustls::rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _m: &[u8],
                _c: &CertificateDer<'_>,
                _d: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, tokio_rustls::rustls::Error>
            {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _m: &[u8],
                _c: &CertificateDer<'_>,
                _d: &DigitallySignedStruct,
            ) -> std::result::Result<HandshakeSignatureValid, tokio_rustls::rustls::Error>
            {
                Ok(HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
                vec![
                    tokio_rustls::rustls::SignatureScheme::RSA_PKCS1_SHA256,
                    tokio_rustls::rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                    tokio_rustls::rustls::SignatureScheme::ED25519,
                    tokio_rustls::rustls::SignatureScheme::RSA_PSS_SHA256,
                ]
            }
        }
        config
            .dangerous()
            .set_certificate_verifier(Arc::new(NoVerify));
    }
    TlsConnector::from(Arc::new(config))
}

/// SNI：域名或 IP 形式
fn server_name(
    host: &str,
    fallback_ip: IpAddr,
) -> Result<tokio_rustls::rustls::pki_types::ServerName<'static>> {
    use tokio_rustls::rustls::pki_types::ServerName;
    ServerName::try_from(host.to_string())
        .or_else(|_| ServerName::try_from(fallback_ip.to_string()))
        .map_err(|e| Error::Addr(format!("SNI 非法 {host:?}: {e}")))
}

/// 借用流读满（避免泛型复杂度）
async fn stream_read_exact<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    buf: &mut [u8],
) -> std::result::Result<(), std::io::Error> {
    tokio::io::AsyncReadExt::read_exact(s, buf)
        .await
        .map(|_| ())
}

// ---------------------------------------------------------------------------
// DoH（RFC 8484）
// ---------------------------------------------------------------------------

async fn query_doh(
    server: &ServerAddr,
    domain: &str,
    qtype: QType,
    ctx: &QueryCtx,
) -> Result<wire::Message> {
    let dial_tag = pool_dial_tag(server, ctx);
    let key = format!(
        "doh|{dial_tag}|{}|{}|{}|{}",
        server.host, server.port, server.skip_verify, server.path
    );

    // 复用空闲长连接；服务端可能已静默回收（keep-alive 超时），失败则新拨重试一次
    if let Some(mut tls) = pool_take(&key) {
        match doh_query_on(&mut tls, server, domain, qtype).await {
            Ok((msg, reusable)) => {
                if reusable {
                    pool_put(&key, tls);
                }
                return Ok(msg);
            }
            Err(_) => drop(tls), // 复用连接失效：落回新拨
        }
    }
    let mut tls = dial_doh(server, ctx).await?;
    let (msg, reusable) = doh_query_on(&mut tls, server, domain, qtype).await?;
    if reusable {
        pool_put(&key, tls);
    }
    Ok(msg)
}

/// 拨号并完成 TLS 握手（支持 respect-rules / #detour 经代理拨号或绑卡直连）
async fn dial_doh(server: &ServerAddr, ctx: &QueryCtx) -> Result<DnsTlsStream> {
    let connector = webpki_connector(server.skip_verify);
    let (stream, fallback_ip) = dial_dns_tcp(server, ctx).await?;
    let sni = server_name(&server.host, fallback_ip)?;
    with_timeout(connector.connect(sni, stream)).await
}

fn format_http_host_header(host: &str, port: u16) -> String {
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

/// 在已建立的 DoH 连接上执行单次 HTTP/1.1 查询。
/// 返回 (DNS 消息, 连接是否可复用)；服务端声明 Connection: close 时不可复用。
async fn doh_query_on(
    tls: &mut DnsTlsStream,
    server: &ServerAddr,
    domain: &str,
    qtype: QType,
) -> Result<(wire::Message, bool)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let id = query_id();
    let q = wire::build_query(id, domain, qtype);
    let host_header = format_http_host_header(&server.host, server.port);
    // keep-alive 请求：连接查询后归还连接池复用
    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        server.path,
        q.len()
    );
    tls.write_all(req.as_bytes()).await?;
    tls.write_all(&q).await?;
    tls.flush().await?;

    // 读响应头 + body
    let mut head = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = tls.read(&mut byte).await?;
        if n == 0 {
            return Err(Error::Proto("DoH: 响应中断"));
        }
        head.push(byte[0]);
        if head.len() > 64 * 1024 {
            return Err(Error::Proto("DoH: 响应头过长"));
        }
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let (status, headers) = parse_http_head(&head)?;
    if status != 200 {
        return Err(Error::Dns(format!("DoH: HTTP {status}")));
    }
    let reusable = !headers
        .iter()
        .any(|(k, v)| k == "connection" && v.to_ascii_lowercase().contains("close"));
    let body = read_http_body(tls, &headers).await?;

    let msg = wire::parse_response(&body).ok_or(Error::Proto("DoH: DNS 消息解析失败"))?;
    Ok((msg, reusable))
}

/// 解析 HTTP/1.1 响应头：返回 (状态码, 小写头名 → 值)
fn parse_http_head(head: &[u8]) -> Result<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).map_err(|_| Error::Proto("DoH: 头非 utf8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(Error::Proto("DoH: 状态行非法"))?;
    let mut headers = Vec::new();
    for l in lines {
        if l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok((status, headers))
}

/// 按 Content-Length / chunked / EOF 三种方式读 body
async fn read_http_body<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    headers: &[(String, String)],
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let get = |k: &str| {
        headers
            .iter()
            .find(|(hk, _)| hk == k)
            .map(|(_, v)| v.clone())
    };
    if let Some(len) = get("content-length").and_then(|v| v.parse::<usize>().ok()) {
        let mut body = vec![0u8; len];
        s.read_exact(&mut body).await?;
        return Ok(body);
    }
    if get("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
        // chunked：读 [size hex]\r\n[data]\r\n ... 0\r\n[\r\n]
        let mut body = Vec::new();
        let mut line = Vec::new();
        loop {
            let mut b = [0u8; 1];
            if s.read(&mut b).await? == 0 {
                break;
            }
            if b[0] == b'\n' {
                if line.ends_with(b"\r") {
                    line.pop();
                }
                let size_str = String::from_utf8_lossy(&line);
                let size =
                    usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16)
                        .unwrap_or(0);
                line.clear();
                if size == 0 {
                    break;
                }
                let mut chunk = vec![0u8; size];
                s.read_exact(&mut chunk).await?;
                body.extend_from_slice(&chunk);
                // 吃掉块尾 \r\n
                let mut crlf = [0u8; 2];
                let _ = s.read_exact(&mut crlf).await;
            } else {
                line.push(b[0]);
                if line.len() > 16 {
                    return Err(Error::Proto("DoH: chunk size 行过长"));
                }
            }
        }
        return Ok(body);
    }
    // Connection: close — 读到 EOF
    let mut body = Vec::new();
    s.read_to_end(&mut body).await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;

    /// interface-name 写网卡别名（mihomo 写法）也必须能解析；此前只认适配器 GUID 名，
    /// 写 "WLAN" / "以太网" 会静默不绑定，开着别的 TUN 时流量照样被它吞掉
    #[cfg(windows)]
    #[test]
    fn windows_interface_alias_resolves() {
        assert_eq!(resolve_windows_interface_index("1"), Some(1));
        assert_eq!(
            resolve_windows_interface_index("Loopback Pseudo-Interface 1"),
            Some(1)
        );
        assert_eq!(resolve_windows_interface_index("no-such-nic-xyz"), None);
    }

    /// DNS 缓存开关与独立缓存开关：以前内核恒开缓存且每个 policy 子解析器
    /// 各自一张表，UI 上的两个开关改不了任何东西。
    #[test]
    fn cache_switch_and_shared_cache() {
        // 关闭缓存：不写也不读
        let disabled = Resolver::new(vec![]).with_cache_enabled(false);
        assert!(!disabled.cache_enabled());
        disabled.cache_store(("example.com".into(), false), Arc::new(vec![]), 60);
        disabled.cache_store_negative(("nope.example".into(), false));
        assert_eq!(
            disabled.cache_arc().lock().unwrap().map.len(),
            0,
            "关闭后不得写缓存"
        );

        let enabled = Resolver::new(vec![]);
        assert!(enabled.cache_enabled());
        enabled.cache_store(
            ("example.com".into(), false),
            Arc::new(vec![IpAddr::V4(std::net::Ipv4Addr::new(93, 184, 216, 34))]),
            60,
        );
        assert_eq!(enabled.cache_arc().lock().unwrap().map.len(), 1);

        // independent-cache=false：policy 子解析器与主解析器共用同一张表
        let mut policy = std::collections::HashMap::new();
        policy.insert(
            "geosite:cn".to_string(),
            serde_yaml::Value::String("223.5.5.5".into()),
        );
        let alone = compile_nameserver_policy_with(&policy, None, None, true);
        assert_eq!(alone.len(), 1);
        assert!(
            !Arc::ptr_eq(&alone[0].resolver.cache_arc(), &enabled.cache_arc()),
            "独立缓存下各解析器持有自己的表"
        );

        let shared = compile_nameserver_policy_with(&policy, None, Some(enabled.cache_arc()), true);
        assert!(
            Arc::ptr_eq(&shared[0].resolver.cache_arc(), &enabled.cache_arc()),
            "非独立缓存下应与主解析器共用同一张表"
        );

        // 缓存关闭时子解析器也一起关闭
        let off = compile_nameserver_policy_with(&policy, None, None, false);
        assert!(!off[0].resolver.cache_enabled());
    }

    #[test]
    fn server_parsing() {
        assert_eq!(
            parse_server("8.8.8.8").map(|s| (s.addr.map(|a| a.to_string()), s.proto)),
            Some((Some("8.8.8.8:53".into()), Proto::Udp))
        );
        assert_eq!(
            parse_server("udp://1.1.1.1:5353").map(|s| s.port),
            Some(5353)
        );
        assert!(matches!(parse_server("tcp://192.168.1.1"), Some(s) if s.proto == Proto::Tcp));
        // DoH
        let doh = parse_server("https://doh.pub/dns-query").unwrap();
        assert_eq!(doh.proto, Proto::Doh);
        assert_eq!(doh.host, "doh.pub");
        assert_eq!(doh.port, 443);
        assert_eq!(doh.path, "/dns-query");
        assert!(doh.addr.is_none());
        // DoH 默认路径
        assert_eq!(parse_server("https://1.1.1.1").unwrap().path, "/dns-query");
        // DoT
        let dot = parse_server("tls://8.8.8.8").unwrap();
        assert_eq!(dot.proto, Proto::Tls);
        assert_eq!(dot.port, 853);
    }

    #[tokio::test]
    async fn system_lookup_works() {
        // 本机回环域名必然可解析
        let r = Resolver::system();
        let ips = r.resolve_domain("localhost", false).await.unwrap();
        assert!(ips.iter().any(|ip| ip.is_loopback()));
    }

    /// 本地 DoH 自环：自签证书 + skip-verify + Content-Length 响应
    #[tokio::test]
    async fn doh_loopback_self_signed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    loop {
                        match tls.read(&mut b).await {
                            Ok(0) => return,
                            Err(_) => return,
                            Ok(_) => {}
                        }
                        buf.push(b[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    let clen: usize = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim() == "content-length")
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);
                    let mut query = vec![0u8; clen];
                    if tls.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    // 固定应答：test.local → 9.9.9.9
                    let resp_msg = {
                        let mut m = Vec::new();
                        m.extend_from_slice(&query[..2]);
                        m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                        // question 段（含 qtype/qclass）原样回带
                        m.extend_from_slice(&query[12..]);
                        m.extend_from_slice(&[
                            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 9, 9, 9, 9,
                        ]);
                        m
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_msg.len()
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.write_all(&resp_msg).await;
                });
            }
        });

        let r = Resolver::new(vec![format!("https://127.0.0.1:{port}/dns-query#insecure")]);
        let ips = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            r.resolve_domain("test.local", false),
        )
        .await
        .expect("resolve 超时")
        .unwrap();
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].to_string(), "9.9.9.9");
    }

    /// 真实 DoH 联测（国内直连 AliDNS）：cargo test -p vp-dns -- --ignored
    #[tokio::test]
    #[ignore]
    async fn doh_live_alidns() {
        let r = Resolver::new(vec!["https://dns.alidns.com/dns-query".into()]);
        assert!(!r.use_system);
        let ips = r
            .resolve_domain("www.baidu.com", false)
            .await
            .expect("AliDNS DoH 解析 www.baidu.com 失败");
        println!("AliDNS DoH 解析成功: {ips:?}");
        assert!(!ips.is_empty());
    }

    /// 真实 DoH 联测（国内直连腾讯 doh.pub）：cargo test -p vp-dns -- --ignored
    #[tokio::test]
    #[ignore]
    async fn doh_live_tencent() {
        let r = Resolver::new(vec!["https://doh.pub/dns-query".into()]);
        assert!(!r.use_system);
        let ips = r
            .resolve_domain("www.baidu.com", false)
            .await
            .expect("Tencent DoH 解析 www.baidu.com 失败");
        println!("Tencent DoH 解析成功: {ips:?}");
        assert!(!ips.is_empty());
    }

    /// 真实 DoT 联测（国内直连 AliDNS DoT 853）：cargo test -p vp-dns -- --ignored
    #[tokio::test]
    #[ignore]
    async fn dot_live_alidns() {
        let r = Resolver::new(vec!["tls://223.5.5.5:853".into()]);
        assert!(!r.use_system);
        let ips = r
            .resolve_domain("www.baidu.com", false)
            .await
            .expect("AliDNS DoT 解析 www.baidu.com 失败");
        println!("AliDNS DoT 解析成功: {ips:?}");
        assert!(!ips.is_empty());
    }

    /// 真实 DoH 联测（需外网直连）：cargo test -p vp-dns -- --ignored
    #[tokio::test]
    #[ignore]
    async fn doh_live_cloudflare() {
        let r = Resolver::new(vec!["https://1.1.1.1/dns-query".into()]);
        assert!(!r.use_system);
        let ips = r.resolve_domain("www.google.com", false).await.unwrap();
        assert!(!ips.is_empty());
        // 证书按 1.1.1.1 签发（cloudflare-dns.com SAN 含 1.1.1.1），SNI 走 IP 形式可能失败，
        // 改用域名上游再验证一次
        let r2 = Resolver::new(vec!["https://dns.google/dns-query".into()]);
        let ips2 = r2.resolve_domain("www.google.com", false).await.unwrap();
        assert!(!ips2.is_empty());
    }

    #[tokio::test]
    async fn cname_only_server_following() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let _h = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if n < 12 {
                    continue;
                }
                let Some((_id, name, _)) = wire::parse_query(&buf[..n]) else {
                    continue;
                };
                let mut m = Vec::new();
                m.extend_from_slice(&buf[..2]); // ID
                m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]); // 1 answer
                m.extend_from_slice(&buf[12..n]); // question
                if name.contains("alias") {
                    // 返回纯 CNAME alias.com -> target.com
                    m.extend_from_slice(&[
                        0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 30, 0, 12, 6, b't', b'a', b'r', b'g',
                        b'e', b't', 3, b'c', b'o', b'm', 0,
                    ]);
                } else {
                    // 返回 A 7.7.7.7
                    m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 7, 7, 7, 7]);
                }
                let _ = sock.send_to(&m, from).await;
            }
        });
        let r = Resolver::new(vec![format!("udp://{addr}")]);
        let ips = r
            .resolve_domain("alias.com", false)
            .await
            .expect("CNAME 跟随解析失败");
        assert_eq!(ips.len(), 1);
        assert_eq!(ips[0].to_string(), "7.7.7.7");
    }

    async fn spawn_mock_dns(ip: [u8; 4]) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if n < 12 {
                    continue;
                }
                let mut m = Vec::new();
                m.extend_from_slice(&buf[..2]);
                m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                m.extend_from_slice(&buf[12..n]);
                m.extend_from_slice(&[
                    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, ip[0], ip[1], ip[2], ip[3],
                ]);
                let _ = sock.send_to(&m, from).await;
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn nameserver_policy_routing() {
        let (primary_addr, _h1) = spawn_mock_dns([10, 0, 0, 1]).await;
        let (policy_addr, _h2) = spawn_mock_dns([8, 8, 8, 8]).await;

        let mut policy_map = std::collections::HashMap::new();
        policy_map.insert(
            "*.google.com".into(),
            serde_yaml::Value::String(format!("udp://{}", policy_addr)),
        );

        let policies = compile_nameserver_policy(&policy_map, None);
        let resolver = Resolver::build(
            vec![format!("udp://{}", primary_addr)],
            Vec::new(),
            policies,
            None,
        );

        let tun = resolver.resolve_tun("tun.google.com", false).await.unwrap();
        assert_eq!(tun[0].to_string(), "8.8.8.8");
        // 匹配 policy 的域名解析到 8.8.8.8
        let google_ips = resolver
            .resolve_domain("www.google.com", false)
            .await
            .unwrap();
        assert_eq!(google_ips[0].to_string(), "8.8.8.8");

        // 不匹配 policy 的普通域名解析到 10.0.0.1
        let normal_ips = resolver.resolve_domain("example.com", false).await.unwrap();
        assert_eq!(normal_ips[0].to_string(), "10.0.0.1");
    }

    #[tokio::test]
    async fn fallback_filter_domain_routing() {
        let (primary_addr, _h1) = spawn_mock_dns([10, 0, 0, 1]).await;
        let (fallback_addr, _h2) = spawn_mock_dns([1, 1, 1, 1]).await;

        let ff_cfg = vp_config::FallbackFilterConfig {
            geoip: false,
            geoip_code: "CN".into(),
            ipcidr: vec![],
            domain: vec!["+.twitter.com".into()],
            geosite: vec![],
        };
        let filter = compile_fallback_filter(&ff_cfg, None, None);

        let resolver = Resolver::build(
            vec![format!("udp://{}", primary_addr)],
            vec![format!("udp://{}", fallback_addr)],
            Vec::new(),
            Some(filter),
        );

        let tun = resolver
            .resolve_tun("tun.twitter.com", false)
            .await
            .unwrap();
        assert_eq!(tun[0].to_string(), "1.1.1.1");
        // 命中 fallback-filter domain 的域名直接走 fallback
        let twitter_ips = resolver
            .resolve_domain("api.twitter.com", false)
            .await
            .unwrap();
        assert_eq!(twitter_ips[0].to_string(), "1.1.1.1");

        // 普通域名走 primary
        let normal_ips = resolver.resolve_domain("baidu.com", false).await.unwrap();
        assert_eq!(normal_ips[0].to_string(), "10.0.0.1");
    }

    #[tokio::test]
    async fn fallback_filter_cidr_poison_rejection() {
        // 主 DNS 返回污染网段 240.0.0.1 (Bogon)
        let (poison_primary, _h1) = spawn_mock_dns([240, 0, 0, 1]).await;
        // Fallback 返回正常 IP 1.1.1.1
        let (clean_fallback, _h2) = spawn_mock_dns([1, 1, 1, 1]).await;

        let ff_cfg = vp_config::FallbackFilterConfig {
            geoip: false,
            geoip_code: "CN".into(),
            ipcidr: vec!["240.0.0.0/4".into()],
            domain: vec![],
            geosite: vec![],
        };
        let filter = compile_fallback_filter(&ff_cfg, None, None);

        let resolver = Resolver::build(
            vec![format!("udp://{}", poison_primary)],
            vec![format!("udp://{}", clean_fallback)],
            Vec::new(),
            Some(filter),
        );

        // 主 DNS 返回的 IP 命中 240.0.0.0/4 污染列表，被自动拒绝并降级切换到 fallback (1.1.1.1)
        let ips = resolver
            .resolve_domain("blocked-service.com", false)
            .await
            .unwrap();
        assert_eq!(ips[0].to_string(), "1.1.1.1");
    }

    #[test]
    fn parse_server_detour_and_insecure() {
        let s1 = parse_server("https://1.1.1.1/dns-query#PROXY").unwrap();
        assert_eq!(s1.detour.as_deref(), Some("PROXY"));
        assert!(!s1.skip_verify);
        assert_eq!(s1.addr.map(|a| a.to_string()), Some("1.1.1.1:443".into()));

        let s2 = parse_server("https://dns.google/dns-query#PROXY#insecure").unwrap();
        assert_eq!(s2.detour.as_deref(), Some("PROXY"));
        assert!(s2.skip_verify);
        assert!(s2.addr.is_none());

        let s3 = parse_server("tls://1.1.1.1:853#insecure&CustomGroup").unwrap();
        assert_eq!(s3.detour.as_deref(), Some("CustomGroup"));
        assert!(s3.skip_verify);
        assert_eq!(s3.proto, Proto::Tls);

        let s4 = parse_server("https://[2606:4700:4700::1111]/dns-query#PROXY").unwrap();
        assert_eq!(s4.host, "2606:4700:4700::1111");
        assert_eq!(s4.port, 443);
        assert_eq!(
            s4.addr.map(|a| a.to_string()),
            Some("[2606:4700:4700::1111]:443".into())
        );
        assert_eq!(s4.detour.as_deref(), Some("PROXY"));
        assert_eq!(
            format_http_host_header(&s4.host, s4.port),
            "[2606:4700:4700::1111]"
        );

        let s5 = parse_server("https://[2001:4860:4860::8888]:8443/dns-query").unwrap();
        assert_eq!(s5.host, "2001:4860:4860::8888");
        assert_eq!(s5.port, 8443);
        assert_eq!(
            format_http_host_header(&s5.host, s5.port),
            "[2001:4860:4860::8888]:8443"
        );
    }

    #[tokio::test]
    async fn doh_respect_rules_and_detour_routes_via_dialer_without_reentry() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

        let cert = rcgen::generate_simple_self_signed(vec!["dns.example.test".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = Arc::new(TlsAcceptor::from(Arc::new(config)));

        let calls = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
        let calls_ref = calls.clone();

        // Mock policy sub-resolver + primary resolver sharing parent dialer
        let mut policy_map = std::collections::HashMap::new();
        policy_map.insert(
            "*.proxied.example".into(),
            serde_yaml::Value::String("https://dns.example.test/dns-query#PROXY#insecure".into()),
        );
        let policies = compile_nameserver_policy(&policy_map, None);
        let resolver = Arc::new(
            Resolver::build(
                vec!["https://1.1.1.1/dns-query#insecure".into()],
                Vec::new(),
                policies,
                None,
            )
            .with_respect_rules(true),
        );

        let resolver_weak = Arc::downgrade(&resolver);
        let dialer: DnsDialFn = Arc::new(move |dst, detour| {
            let calls = calls_ref.clone();
            let acceptor = acceptor.clone();
            let resolver_weak = resolver_weak.clone();
            Box::pin(async move {
                calls
                    .lock()
                    .unwrap()
                    .push((dst.to_string(), detour.clone()));
                // Verify nested `in_dns_dial()` reentrancy guard: calling resolve inside dialer
                // uses IN_DNS_DIAL=true so it never infinitely recurses into dialer again.
                assert!(in_dns_dial());
                if let Some(r) = resolver_weak.upgrade() {
                    let _ = r.lookup_hosts("localhost", false);
                }
                let (client_end, server_end) = tokio::io::duplex(16 * 1024);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(server_end).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    loop {
                        match tls.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        buf.push(b[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    let clen: usize = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim() == "content-length")
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);
                    let mut query = vec![0u8; clen];
                    if tls.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    let mut resp_msg = Vec::new();
                    resp_msg.extend_from_slice(&query[..2]);
                    resp_msg.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    resp_msg.extend_from_slice(&query[12..]);
                    resp_msg.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 8, 8, 4, 4,
                    ]);
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_msg.len()
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.write_all(&resp_msg).await;
                    let _ = tls.flush().await;
                });
                Ok(Box::new(client_end) as BoxedDnsStream)
            })
        });
        resolver.set_dialer(dialer);

        // 1) Primary DoH via respect-rules=true -> dialer gets 1.1.1.1:443 with detour=None
        let ips1 = resolver
            .resolve_domain("leak-test.example", false)
            .await
            .unwrap();
        assert_eq!(ips1.as_slice(), &[IpAddr::from([8, 8, 4, 4])]);

        // 2) Policy sub-resolver inherits parent's dialer and respects `#PROXY` detour for domain DoH
        let ips2 = resolver
            .resolve_domain("sub.proxied.example", false)
            .await
            .unwrap();
        assert_eq!(ips2.as_slice(), &[IpAddr::from([8, 8, 4, 4])]);

        let recorded = calls.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                ("1.1.1.1:443".to_string(), None),
                (
                    "dns.example.test:443".to_string(),
                    Some("PROXY".to_string())
                ),
            ]
        );
    }

    #[tokio::test]
    async fn joinset_multi_server_preserves_in_dns_dial_reentrancy_guard() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = Arc::new(TlsAcceptor::from(Arc::new(config)));

        let calls = Arc::new(Mutex::new(Vec::<String>::new()));
        let calls_ref = calls.clone();

        let mut policy_map = std::collections::HashMap::new();
        policy_map.insert(
            "*.loop-test.example".into(),
            serde_yaml::Value::Sequence(vec![
                serde_yaml::Value::String("https://127.0.0.1:443/dns-query#PROXY#insecure".into()),
                serde_yaml::Value::String(
                    "https://doh.loop-test.example/dns-query#PROXY#insecure".into(),
                ),
            ]),
        );
        let policies = compile_nameserver_policy(&policy_map, None);
        let resolver = Arc::new(
            Resolver::build(
                vec!["https://127.0.0.1:443/dns-query#PROXY#insecure".into()],
                Vec::new(),
                policies,
                None,
            )
            .with_respect_rules(true),
        );

        let resolver_weak = Arc::downgrade(&resolver);
        let dialer: DnsDialFn = Arc::new(move |dst, _detour| {
            let calls = calls_ref.clone();
            let acceptor = acceptor.clone();
            let resolver_weak = resolver_weak.clone();
            Box::pin(async move {
                assert!(in_dns_dial());
                let count = {
                    let mut g = calls.lock().unwrap();
                    g.push(dst.to_string());
                    g.len()
                };
                if count > 8 {
                    return Err(Error::Dns("dialer reentered too many times".into()));
                }
                // Simulate WireGuard outbound resolving domain DoH server via multi-server policy
                if !dst.host.to_string().contains("127.0.0.1") {
                    if let Some(r) = resolver_weak.upgrade() {
                        let _ = r.resolve_domain(&dst.host.to_string(), false).await;
                    }
                    return Err(Error::Dns("no direct route for domain DoH".into()));
                }
                let (client_end, server_end) = tokio::io::duplex(16 * 1024);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(server_end).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut b = [0u8; 1];
                    loop {
                        match tls.read(&mut b).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        buf.push(b[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                    let clen: usize = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.trim() == "content-length")
                        .and_then(|(_, v)| v.trim().parse().ok())
                        .unwrap_or(0);
                    let mut query = vec![0u8; clen];
                    if tls.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    let mut resp_msg = Vec::new();
                    resp_msg.extend_from_slice(&query[..2]);
                    resp_msg.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                    resp_msg.extend_from_slice(&query[12..]);
                    resp_msg.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34,
                    ]);
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_msg.len()
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.write_all(&resp_msg).await;
                    let _ = tls.flush().await;
                });
                Ok(Box::new(client_end) as BoxedDnsStream)
            })
        });
        resolver.set_dialer(dialer);

        let ips = resolver
            .resolve_domain("app.loop-test.example", false)
            .await
            .unwrap();
        assert_eq!(ips.as_slice(), &[IpAddr::from([93, 184, 216, 34])]);

        // Without IN_DNS_DIAL propagation across JoinSet::spawn, `doh.loop-test.example`
        // would recursively dial `127.0.0.1:443` and `doh.loop-test.example:443` exponentially.
        let recorded = calls.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2, "unexpected dialer storm: {recorded:?}");
    }
}
