//! vp-app：应用组装层。配置 → 运行时（出站/组/规则/路由/入站/控制器 API）。

pub mod api;
pub mod consts;
pub mod logger;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
#[allow(unused_imports)]
use tracing::{debug, info, warn};

use vp_common::{Error, Result, Stats};
use vp_config::Format;
use vp_core::{ConnTable, InboundCtx, Outbound, Resolution, Router, Session};
use vp_dns::Resolver;
use vp_protocol::{InboundKind, OutboundDeps, build_inbound_with_gate, build_outbound};
use vp_router::{Router as InnerRouter, RouterSpec, group_spec};
use vp_rule::{CompileEnv, geosite::GeoSiteDb};

type StartRefresh =
    Box<dyn FnOnce(std::sync::Weak<RouterHandle>) -> tokio::task::JoinHandle<()> + Send>;

type ProxySpec = (String, PathBuf, u64, Option<String>);
type ProxyJobs = HashMap<String, (ProxySpec, tokio::task::AbortHandle)>;

/// 后台定时刷新任务（rule-provider / proxy-provider）的句柄登记处。
///
/// 以前这些任务是 fire-and-forget 的 detached task：热重载换掉配置后，
/// 旧任务还在按旧配置继续拉取、甚至用旧规则去 swap 新 Router。
/// 现在统一登记，重载时先 abort 旧的一批再按新配置重建。
///
/// 两类任务的生命周期不同，分开登记：
/// - rule-provider 刷新任务绑定的是"这一代配置"（rules_spec / providers /
///   geosite…），热重载后整代作废，必须 abort 再按新配置重建；
/// - proxy-provider 刷新任务只持有 App 弱引用，靠 `app.reload()` 应用新节点，
///   热重载后仍是同一个 App，不能跟着 rule-provider 一起被停掉。
#[derive(Clone, Default)]
pub struct BackgroundTasks {
    rule_handles: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
    proxy_handles: Arc<std::sync::Mutex<ProxyJobs>>,
    owner: Arc<std::sync::OnceLock<std::sync::Weak<App>>>,
    reload: Arc<tokio::sync::Mutex<()>>,
    persister: Arc<std::sync::Mutex<Option<vp_dns::FakeIpPersister>>>,
}

impl BackgroundTasks {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记当前这一代 rule-provider 刷新任务。
    pub fn register_rule_refresh(&self, handles: Vec<tokio::task::AbortHandle>) {
        if handles.is_empty() {
            return;
        }
        self.rule_handles.lock().unwrap().extend(handles);
    }

    /// 只中止 rule-provider 那一代刷新任务（热重载换配置前调用）。
    ///
    /// proxy-provider 的刷新任务不能一起停：它们靠 App 弱引用活着，
    /// 热重载后还要按新配置继续定时刷新节点列表。
    pub fn abort_rule_refresh(&self) {
        let handles = {
            let mut guard = self.rule_handles.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            handle.abort();
        }
    }

    /// 中止全部后台刷新任务（rule-provider 与 proxy-provider 都停）。
    pub fn abort_all(&self) {
        self.abort_rule_refresh();
        let handles = {
            let mut guard = self.proxy_handles.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for (_, (_, handle)) in handles {
            handle.abort();
        }
    }

    pub fn rule_refresh_len(&self) -> usize {
        self.rule_handles.lock().unwrap().len()
    }

    pub fn proxy_refresh_len(&self) -> usize {
        self.proxy_handles.lock().unwrap().len()
    }

    /// 仍在运行的 proxy-provider 刷新任务数（热重载后它们必须还活着）。
    pub fn live_proxy_refresh_len(&self) -> usize {
        self.proxy_handles
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, (_, h))| !h.is_finished())
            .count()
    }

    pub fn len(&self) -> usize {
        self.rule_refresh_len() + self.proxy_refresh_len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 热替换路由句柄：入站持有它，重载时替换内部 Router
pub struct RouterHandle {
    inner: RwLock<Arc<InnerRouter>>,
    staged: std::sync::Mutex<Option<StartRefresh>>,
    refresh: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for RouterHandle {
    fn drop(&mut self) {
        if let Some(task) = self.refresh.get_mut().take() {
            task.abort();
        }
    }
}

impl RouterHandle {
    pub fn new(router: Arc<InnerRouter>) -> Self {
        RouterHandle {
            inner: RwLock::new(router),
            staged: Default::default(),
            refresh: Default::default(),
        }
    }

    pub fn swap(&self, router: Arc<InnerRouter>) {
        let old = {
            let mut guard = self.inner.write().unwrap();
            std::mem::replace(&mut *guard, router)
        };
        // 旧 Router 的健康检查等后台任务随即终止，防止热更新后任务滞留
        old.abort_background_tasks();
    }

    pub fn current(&self) -> Arc<InnerRouter> {
        self.inner.read().unwrap().clone()
    }
}

/// 网络变化 / DNS 刷新时清掉短期失败缓存：切网后不能再沿用旧网络的失败结论。
pub fn clear_dns_failure_cache() {
    vp_tun::clear_dns_fail_cache();
}

#[async_trait]
impl Router for RouterHandle {
    async fn pick(&self, sess: &Session) -> Resolution {
        self.current().pick(sess).await
    }

    async fn explain(&self, sess: &Session) -> vp_core::RouteTrace {
        self.current().explain(sess).await
    }

    fn needs_process(&self) -> bool {
        self.current().needs_process()
    }

    fn fallback_proxy_outbound(&self) -> Option<Arc<dyn vp_core::Outbound>> {
        self.current().fallback_proxy_outbound()
    }
}

#[derive(Debug, Clone)]
pub struct ConfigMeta {
    pub path: Option<std::path::PathBuf>,
    pub text: String,
    pub fmt: Format,
    pub base_dir: std::path::PathBuf,
}

/// TUN 运行时：热重载可动态增删的 TUN 三件套。
/// 数据面任务 + fake-ip DNS 服务器任务 + auto-route 路由守卫。
pub struct TunRuntime {
    /// 数据面监督任务（内层数据面异常退出时按退避重建）
    pub data_plane: tokio::task::JoinHandle<()>,
    pub dns_server: Option<tokio::task::JoinHandle<()>>,
    pub route_guard: Option<vp_tun::auto_route::AutoRouteGuard>,
    /// 数据面健康状态（数据面异常退出后由监督任务重建，状态实时可查）
    pub health: vp_tun::SharedTunHealth,
    /// 当前内层数据面句柄：停用时一并中止，否则只中止监督任务会把它漏在后台
    pub inner_data_plane: TunDataPlane,
}

/// 当前内层数据面任务的中止句柄。监督任务每次重建后更新，
/// 由 `TunRuntime::shutdown` 停用：中止内层数据面，并让监督任务不再重建。
#[derive(Clone, Default)]
pub struct TunDataPlane {
    current: Arc<std::sync::Mutex<Option<tokio::task::AbortHandle>>>,
    stopped: Arc<std::sync::atomic::AtomicBool>,
}

impl TunDataPlane {
    fn set(&self, handle: &tokio::task::JoinHandle<()>) {
        let mut slot = self.current.lock().unwrap();
        if self.is_stopped() {
            handle.abort();
        } else {
            *slot = Some(handle.abort_handle());
        }
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// 停用：标记不再重建，并中止当前正在跑的内层数据面任务。
    pub fn stop(&self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let current = self.current.lock().unwrap().take();
        if let Some(h) = current {
            h.abort();
        }
    }
}

impl TunRuntime {
    /// 热停用 TUN：先 drop 路由守卫（Drop 内自动恢复路由表），再停 DNS 劫持与数据面。
    pub fn shutdown(mut self) {
        #[cfg(windows)]
        vp_transport::set_bind_interface_index(0);
        let _ = self.route_guard.take();
        if let Some(h) = self.dns_server.take() {
            h.abort();
        }
        // 主动停用不算异常退出：健康状态如实标为已停止，但保留累计失败次数
        if let Ok(mut h) = self.health.lock() {
            h.running = false;
        }
        // 内层数据面句柄在监督任务里，abort 监督任务只会把它 drop 掉（脱钩），
        // 设备 fd 还开着、转发还在跑。先停内层数据面，再中止监督任务。
        self.inner_data_plane.stop();
        self.data_plane.abort();
    }
}

impl Drop for TunRuntime {
    fn drop(&mut self) {
        #[cfg(windows)]
        vp_transport::set_bind_interface_index(0);
    }
}

/// 热重载后的 TUN 差量同步：新配置 `tun.enable` 与运行时不一致时，动态启停 TUN 入站。
/// 开关一致则为空操作（mtu 等参数变化仍需走重启路径，这里只处理免重启的开关切换）。
/// 失败时保持原状（旧配置、旧 TUN 状态原样保留），由调用方向控制端回报错误。
pub async fn sync_tun_state(
    tun_runtime: &Arc<RwLock<Option<TunRuntime>>>,
    router: &Arc<RouterHandle>,
    stats: &Arc<Stats>,
    conns: &Arc<ConnTable>,
    dns_handle: &Arc<vp_dns::DnsRuntimeHandle>,
    new_cfg: &vp_config::Config,
) -> Result<()> {
    let want_on = new_cfg.tun.as_ref().map(|t| t.enable).unwrap_or(false);
    let is_on = tun_runtime.read().unwrap().is_some();
    if want_on == is_on {
        return Ok(());
    }
    if want_on {
        let ctx = InboundCtx {
            router: router.clone(),
            stats: stats.clone(),
            conns: conns.clone(),
        };
        let rt = start_tun_runtime(new_cfg, dns_handle.clone(), ctx).await?;
        info!("TUN 模式已热开启（无重启）");
        *tun_runtime.write().unwrap() = Some(rt);
    } else if let Some(rt) = tun_runtime.write().unwrap().take() {
        info!("TUN 模式已热关闭（无重启），路由表已恢复");
        rt.shutdown();
    }
    Ok(())
}

fn parse_dns_listen(s: &str, default_bind: &str) -> Result<std::net::SocketAddr> {
    let s = s.trim();
    if let Ok(addr) = s.parse::<std::net::SocketAddr>() {
        return Ok(addr);
    }
    let default_ip = if default_bind == "*" || default_bind.is_empty() {
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        default_bind
            .parse::<std::net::IpAddr>()
            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    };

    if let Some(port_str) = s.strip_prefix(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|e| Error::Config(format!("dns.listen 端口非法 {s}: {e}")))?;
        return Ok(std::net::SocketAddr::new(default_ip, port));
    }
    if let Ok(port) = s.parse::<u16>() {
        return Ok(std::net::SocketAddr::new(default_ip, port));
    }
    Err(Error::Config(format!("dns.listen 地址格式非法: {s}")))
}

/// 启动 TUN 三件套（fake-ip DNS 服务器、TUN 数据面、auto-route 路由守卫）。
/// 启动与热重载共用：设备创建失败返回 Err；DNS 监听 / auto-route 失败仅告警
/// （与既有启动语义一致：TUN 建不起来不该拦住整个内核）。
async fn start_tun_runtime(
    cfg: &vp_config::Config,
    dns_handle: Arc<vp_dns::DnsRuntimeHandle>,
    ctx: InboundCtx,
) -> Result<TunRuntime> {
    let dns = dns_handle.resolver();
    let tun_cfg = cfg
        .tun
        .as_ref()
        .ok_or_else(|| Error::Config("配置缺少 tun 段".into()))?;
    if !tun_cfg.enable {
        return Err(Error::Config("tun.enable = false".into()));
    }
    // Fake-IP 关闭时 TUN 数据面仍需要一个池对象占位（反查只读不写），
    // 但这个池是空的、也不注册成全局池：全局池一旦存在，其它入站与独立 DNS
    // 就可能又把虚拟 IP 发出去。
    let fake_ip_enabled = cfg.dns.fake_ip_enabled();
    let pool_arc =
        match dns
            .fake_ip()
            .cloned()
            .or_else(vp_dns::get_global_fake_ip_pool)
        {
            Some(p) => p,
            None => {
                let p = Arc::new(vp_dns::FakeIpPool::new(&tun_cfg.fake_ip_range).ok_or_else(
                    || Error::Config(format!("fake-ip 网段非法: {}", tun_cfg.fake_ip_range)),
                )?);
                if fake_ip_enabled {
                    vp_dns::set_global_fake_ip_pool(Some(p.clone()));
                }
                p
            }
        };
    let dns_server_handle = if cfg.dns.listen.is_none() {
        let dns_listen: std::net::SocketAddr = "0.0.0.0:53".parse().unwrap();
        let dns_srv = vp_dns::DnsServer::new_live(dns_listen, dns_handle.clone());
        match dns_srv.spawn_handle().await {
            Ok((bound, handle)) => {
                info!("dns 服务器（fake-ip 劫持）监听 {bound}");
                Some(handle)
            }
            Err(e) => {
                tracing::info!(
                    "宿主机 53 端口外部监听未占用 (TUN 模式下由虚拟网卡 IP 协议栈无损劫持接管 53 端口流量): {e}"
                );
                None
            }
        }
    } else {
        None
    };
    let t = vp_tun::TunConfig {
        address: tun_cfg
            .address
            .parse()
            .map_err(|e| Error::Config(format!("tun 地址非法: {e}")))?,
        netmask: tun_cfg
            .netmask
            .parse()
            .map_err(|e| Error::Config(format!("tun 掩码非法: {e}")))?,
        mtu: tun_cfg.mtu,
        fake_ip_range: tun_cfg.fake_ip_range.clone(),
        fake_ip_enabled,
        dns_hijack: true,
        fd: tun_cfg.fd,
        ring_capacity: tun_cfg.ring_capacity,
    };
    let tun_in = Arc::new(
        vp_tun::TunInbound::new(t, "tun")
            .with_dns(
                pool_arc,
                dns,
                cfg.dns.fake_ip_filter.clone(),
                cfg.dns.is_ipv6(cfg.ipv6),
            )
            // DNS 热重载（上游/hosts/过滤名单/ipv6）后数据面读实时句柄，
            // 不必重建 TUN 也不必重启内核。
            .with_dns_handle(dns_handle.clone()),
    );
    if tun_cfg.auto_route {
        #[cfg(windows)]
        if let Some(if_idx) = vp_transport::detect_default_physical_interface() {
            vp_transport::set_bind_interface_index(if_idx);
        }
        #[cfg(not(windows))]
        if cfg.interface_name.is_none() {
            if let Some(if_name) = vp_transport::detect_default_physical_interface_name() {
                vp_transport::set_bind_interface_name(Some(if_name));
            }
        }
    }

    // 先同步建一次设备：创建失败要立刻返回 Err（热重载路径据此上报），
    // 不能留给后台监督任务吞掉。成功后再交给监督任务持续守护。
    let first = tun_in
        .clone()
        .start_with_handle(ctx.clone())
        .await
        .map_err(|e| Error::Other(format!("TUN 启动失败（需要管理员权限）: {e}")))?;
    let health = tun_in.health();
    let (data_plane, inner_data_plane) =
        spawn_tun_supervisor(tun_in.clone(), ctx, health.clone(), first);
    info!("TUN 模式已启动（{}）", tun_cfg.address);
    let mut route_guard = None;
    if tun_cfg.auto_route {
        let route_opts = vp_tun::auto_route::AutoRouteOptions {
            mode: tun_cfg.auto_route_mode.clone(),
            route_address: tun_cfg.route_address.clone(),
            route_exclude_address: tun_cfg.route_exclude_address.clone(),
        };
        match vp_tun::auto_route::enable_with_options(
            &tun_cfg.address,
            &tun_cfg.netmask,
            &route_opts,
        ) {
            Ok(guard) => {
                info!("auto-route 已启用 (mode: {:?})", tun_cfg.auto_route_mode);
                route_guard = Some(guard);
            }
            Err(e) => {
                let err_msg = format!("auto-route 启用失败（需管理员权限）: {e}");
                tracing::error!("{err_msg}");
                if tun_cfg.strict.unwrap_or(false) {
                    return Err(Error::Other(err_msg));
                }
            }
        }
    }
    Ok(TunRuntime {
        data_plane,
        dns_server: dns_server_handle,
        route_guard,
        health,
        inner_data_plane,
    })
}

/// TUN 数据面监督任务：数据面异常退出后按退避重建，连续失败到上限就停手
/// 并保留错误，避免"VPN 显示已连接但流量全断"的静默故障。
///
/// 数据面健康状态由 `vp_tun::TunHealth` 统一维护：`running`（当前是否有活着的
/// 数据面）、`error`（最近一次异常原因）、`failures`（累计异常退出次数）。
fn spawn_tun_supervisor(
    tun_in: Arc<vp_tun::TunInbound>,
    ctx: InboundCtx,
    health: vp_tun::SharedTunHealth,
    first: tokio::task::JoinHandle<()>,
) -> (tokio::task::JoinHandle<()>, TunDataPlane) {
    supervise_tun(ctx.conns.clone(), health, first, move || {
        tun_in.clone().start_with_handle(ctx.clone())
    })
}

fn supervise_tun<F, Fut>(
    conns: Arc<ConnTable>,
    health: vp_tun::SharedTunHealth,
    first: tokio::task::JoinHandle<()>,
    mut restart: F,
) -> (tokio::task::JoinHandle<()>, TunDataPlane)
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<tokio::task::JoinHandle<()>>> + Send,
{
    let inner_data_plane = TunDataPlane::default();
    inner_data_plane.set(&first);
    let inner = inner_data_plane.clone();
    let supervisor = tokio::spawn(async move {
        let mut handle = first;
        let mut attempts = 0;
        loop {
            let started = tokio::time::Instant::now();
            let exit = handle.await;
            if inner.is_stopped() {
                return;
            }
            if started.elapsed() >= std::time::Duration::from_secs(60) {
                attempts = 0;
            }
            {
                let mut h = health.lock().unwrap();
                h.running = false;
                if h.error.is_none() {
                    h.failures = h.failures.saturating_add(1);
                    h.error = Some(match exit {
                        Ok(()) => "TUN 数据面意外停止".into(),
                        Err(_) => "TUN 数据面任务异常".into(),
                    });
                }
            }
            conns.close_all();
            // Only await a newly created task. A failed open has no task to join.
            loop {
                if attempts >= TUN_RESTART_LIMIT {
                    warn!("TUN 数据面无法恢复，通知宿主释放 VPN");
                    return;
                }
                attempts += 1;
                let delay = std::time::Duration::from_millis(tun_restart_backoff(attempts));
                tokio::time::sleep(delay).await;
                if inner.is_stopped() {
                    return;
                }
                match restart().await {
                    Ok(next) => {
                        inner.set(&next);
                        handle = next;
                        break;
                    }
                    Err(e) => {
                        let mut h = health.lock().unwrap();
                        h.running = false;
                        h.failures = h.failures.saturating_add(1);
                        h.error = Some(format!("TUN 数据面重建失败: {e}"));
                    }
                }
            }
        }
    });
    (supervisor, inner_data_plane)
}

/// 数据面连续异常退出的自动恢复上限
const TUN_RESTART_LIMIT: u32 = 5;
/// 首次重建退避（毫秒），之后指数退避，最慢 12.8s 一次
const TUN_RESTART_BACKOFF_MS: u64 = 200;
/// 第 `round` 次重建前的等待时间：200ms 起步指数增长，128 倍封顶。
fn tun_restart_backoff(round: u32) -> u64 {
    let shift = round.saturating_sub(1).min(6);
    TUN_RESTART_BACKOFF_MS.saturating_mul(1u64 << shift)
}

/// TUN 运行时健康状态（供宿主、GUI 与 GET /configs 实时获知真实运行状态）
#[derive(Debug, Clone, serde::Serialize, Default)]
pub struct TunStatus {
    pub enabled: bool,
    pub running: bool,
    pub device: Option<String>,
    pub dns_hijack: bool,
    pub auto_route: bool,
    pub error: Option<String>,
    /// 数据面异常退出后自动恢复的次数；>0 说明发生过隧道中断
    pub failures: u32,
}

/// 独立 DNS 服务端运行时健康状态
#[derive(Debug, Clone, serde::Serialize, Default)]
pub struct DnsStatus {
    pub enabled: bool,
    pub running: bool,
    pub listen: Option<String>,
    pub error: Option<String>,
}

pub struct App {
    pub router: Arc<RouterHandle>,
    pub stats: Arc<Stats>,
    pub conns: Arc<ConnTable>,
    pub listen_ports: Vec<(String, u16)>,
    pub controller: Option<String>,
    /// 重载用：配置元数据
    pub config_meta: Arc<RwLock<Option<ConfigMeta>>>,
    /// TUN 运行时：Some = TUN 已启用。热重载按配置差量动态增删（免重启热切换）。
    pub tun_runtime: Arc<RwLock<Option<TunRuntime>>>,
    /// TUN 运行健康状态
    pub tun_status: Arc<RwLock<TunStatus>>,
    /// 独立 DNS 运行健康状态
    pub dns_status: Arc<RwLock<DnsStatus>>,
    /// 全局 DNS 解析器（启动时快照；热重载后请优先通过 `dns_handle.resolver()` 获取最新实例）
    pub dns: Arc<Resolver>,
    /// 代理节点自身域名专用解析器（`dns.proxy-server-nameserver`，不走 respect-rules，防死锁）
    pub node_resolver: Arc<Resolver>,
    /// 可热替换的 DNS 运行时句柄（standalone `dns.listen` 与 TUN DNS 均读取此句柄）
    pub dns_handle: Arc<vp_dns::DnsRuntimeHandle>,
    /// 最近一次热重载后需要重启才能生效的配置字段列表
    pub restart_required_fields: Arc<RwLock<Vec<String>>>,
    /// 多用户管理器（控制面动态管理 + 认证配额限速）
    pub user_manager: Arc<vp_core::UserManager>,
    /// 内核级 UDP 端口重定向守卫（RAII 自动管理 iptables/ip6tables 规则）
    pub port_redirect_guards: Arc<RwLock<Vec<vp_tun::port_redirect::IptablesPortRedirectGuard>>>,
    /// 后台定时刷新任务（rule-provider / proxy-provider）：热重载时 refresh 换代
    pub background_tasks: BackgroundTasks,
}

impl App {
    /// Attach only after the Android host has verified the local controller.
    /// vp-tun duplicates the borrowed descriptor before returning.
    pub async fn attach_android_tun(&self, fd: i32) -> Result<()> {
        if fd < 0 || self.tun_runtime.read().unwrap().is_some() {
            return Err(Error::Other("Invalid or duplicate Android TUN".into()));
        }
        let mut cfg = {
            let meta = self.config_meta.read().unwrap();
            let meta = meta
                .as_ref()
                .ok_or_else(|| Error::Config("Missing VPN config".into()))?;
            parse_config_for_fmt(&meta.text, meta.fmt)?
        };
        let tun = cfg
            .tun
            .as_mut()
            .ok_or_else(|| Error::Config("Missing TUN".into()))?;
        tun.enable = true;
        tun.fd = Some(fd);
        tun.auto_route = false;
        sync_tun_state(
            &self.tun_runtime,
            &self.router,
            &self.stats,
            &self.conns,
            &self.dns_handle,
            &cfg,
        )
        .await?;
        if !self
            .tun_runtime
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|rt| !rt.data_plane.is_finished())
        {
            if let Some(rt) = self.tun_runtime.write().unwrap().take() {
                rt.shutdown();
            }
            return Err(Error::Other("Android TUN data plane unavailable".into()));
        }
        *self.tun_status.write().unwrap() = TunStatus {
            enabled: true,
            running: true,
            device: Some("VpnService".into()),
            dns_hijack: true,
            ..Default::default()
        };
        Ok(())
    }

    /// 是否存在已在内核中激活生效的 iptables 端口重定向守卫
    pub fn has_port_redirects(&self) -> bool {
        let guards = self
            .port_redirect_guards
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guards.iter().any(|g| g.is_active())
    }
    /// 从配置文本构建并启动（入站开始监听）
    pub async fn start(
        text: &str,
        fmt: Format,
        base_dir: &Path,
        start_listeners: bool,
    ) -> Result<Arc<App>> {
        Self::start_with_tun_fd(text, fmt, base_dir, start_listeners, None).await
    }

    /// 从配置文本与可选 TUN 文件描述符构建并启动（移动端 FFI 用）
    pub async fn start_with_tun_fd(
        text: &str,
        fmt: Format,
        base_dir: &Path,
        start_listeners: bool,
        tun_fd: Option<i32>,
    ) -> Result<Arc<App>> {
        let app = Self::assemble(
            text.to_string(),
            fmt,
            base_dir.to_path_buf(),
            start_listeners,
            true,
            None,
            tun_fd,
        )
        .await?;
        if start_listeners {
            app.start_background_tasks();
        }
        Ok(app)
    }

    /// 从配置文件路径构建并启动
    pub async fn start_from_file(config_path: &Path, start_listeners: bool) -> Result<Arc<App>> {
        Self::start_from_file_with_dir(config_path, None, start_listeners).await
    }

    /// 从配置文件路径与指定工作目录构建并启动
    pub async fn start_from_file_with_dir(
        config_path: &Path,
        work_dir: Option<&Path>,
        start_listeners: bool,
    ) -> Result<Arc<App>> {
        let text = tokio::fs::read_to_string(config_path)
            .await
            .map_err(|e| Error::Config(format!("读取 {} 失败: {e}", config_path.display())))?;
        let fmt = Format::from_path(&config_path.to_string_lossy());
        let base_dir = work_dir
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| config_path.parent().unwrap_or(Path::new(".")).to_path_buf());
        let app = Self::assemble(
            text,
            fmt,
            base_dir,
            start_listeners,
            true,
            Some(config_path.to_path_buf()),
            None,
        )
        .await?;
        if start_listeners {
            app.start_background_tasks();
        }
        Ok(app)
    }

    /// 热重载用：仅重建（不启动监听、不提前篡改进程全局状态），返回新 App 供 router 替换
    pub async fn assemble_for_reload(
        text: &str,
        fmt: vp_config::Format,
        base_dir: &Path,
    ) -> Result<Arc<App>> {
        Self::assemble(
            text.to_string(),
            fmt,
            base_dir.to_path_buf(),
            false,
            false,
            None,
            None,
        )
        .await
    }

    pub async fn reload(&self) -> Result<()> {
        let _lock = self.background_tasks.reload.lock().await;
        self.reload_locked().await
    }

    async fn reload_locked(&self) -> Result<()> {
        let meta = self
            .config_meta
            .read()
            .unwrap()
            .clone()
            .ok_or(Error::Config("无可重载配置".into()))?;

        // 若保留了文件路径，优先从磁盘重新读取最新文本
        let (new_text, new_fmt, new_dir) = if let Some(ref path) = meta.path {
            let t = tokio::fs::read_to_string(path)
                .await
                .map_err(|e| Error::Config(format!("读取 {} 失败: {e}", path.display())))?;
            let fmt = Format::from_path(&path.to_string_lossy());
            let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
            (t, fmt, dir)
        } else {
            (meta.text, meta.fmt, meta.base_dir)
        };

        let ctx = ReloadTarget {
            config_meta: &self.config_meta,
            tun_runtime: &self.tun_runtime,
            router: &self.router,
            stats: &self.stats,
            conns: &self.conns,
            dns_handle: &self.dns_handle,
            user_manager: &self.user_manager,
            restart_required_fields: &self.restart_required_fields,
            background_tasks: &self.background_tasks,
        };
        commit_reload_locked(&ctx, meta.path, &new_text, new_fmt, new_dir).await?;
        info!("配置已平滑热重载");
        Ok(())
    }

    pub async fn reload_with_text(&self, new_text: &str) -> Result<()> {
        let meta = self
            .config_meta
            .read()
            .unwrap()
            .clone()
            .ok_or(Error::Config("无可重载配置".into()))?;

        let ctx = ReloadTarget {
            config_meta: &self.config_meta,
            tun_runtime: &self.tun_runtime,
            router: &self.router,
            stats: &self.stats,
            conns: &self.conns,
            dns_handle: &self.dns_handle,
            user_manager: &self.user_manager,
            restart_required_fields: &self.restart_required_fields,
            background_tasks: &self.background_tasks,
        };
        commit_reload(&ctx, meta.path, new_text, meta.fmt, meta.base_dir).await?;
        info!("配置已通过文本平滑热重载");
        Ok(())
    }
}

pub(crate) struct ReloadTarget<'a> {
    pub config_meta: &'a Arc<RwLock<Option<ConfigMeta>>>,
    pub tun_runtime: &'a Arc<RwLock<Option<TunRuntime>>>,
    pub router: &'a Arc<RouterHandle>,
    pub stats: &'a Arc<Stats>,
    pub conns: &'a Arc<ConnTable>,
    pub dns_handle: &'a Arc<vp_dns::DnsRuntimeHandle>,
    pub user_manager: &'a Arc<vp_core::UserManager>,
    pub restart_required_fields: &'a Arc<RwLock<Vec<String>>>,
    /// 规则刷新任务登记处：热重载换配置时旧的一代必须停掉
    pub background_tasks: &'a BackgroundTasks,
}

fn is_dynamic_user_listener_kind(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "trojan"
            | "vmess"
            | "vless"
            | "anytls"
            | "ss"
            | "hy"
            | "hysteria"
            | "hysteria1"
            | "hy2"
            | "hysteria2"
            | "mux"
            | "multiplex"
            | "tls-mux"
    )
}

fn listener_non_user_fields_equal(a: &vp_config::ListenerCfg, b: &vp_config::ListenerCfg) -> bool {
    a.name == b.name
        && a.kind == b.kind
        && a.port == b.port
        && a.listen == b.listen
        && a.fallback == b.fallback
        && a.cipher == b.cipher
        && a.cert == b.cert
        && a.key == b.key
        && a.shadow_tls == b.shadow_tls
        && a.reality == b.reality
        && a.sni_routes == b.sni_routes
        && a.obfs == b.obfs
        && a.obfs_password == b.obfs_password
        && a.ports == b.ports
        && a.allow_geoip == b.allow_geoip
        && a.block_geoip == b.block_geoip
        && a.allow_asn == b.allow_asn
        && a.block_asn == b.block_asn
        && a.knock == b.knock
        && a.protocol == b.protocol
        && a.alpn == b.alpn
        && a.rrl == b.rrl
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DesiredUserSpec {
    username: String,
    secret: String,
    quota_bytes: Option<u64>,
    rate_limit_up: Option<u32>,
    rate_limit_down: Option<u32>,
    brutal_mbps: Option<u32>,
}

fn collect_dynamic_listener_users(listeners: &[vp_config::ListenerCfg]) -> Vec<DesiredUserSpec> {
    let mut specs = Vec::new();
    let mut seen_secrets = std::collections::HashSet::new();
    for l in listeners {
        if !is_dynamic_user_listener_kind(&l.kind) {
            continue;
        }
        for uc in &l.user_configs {
            if seen_secrets.insert(uc.secret.clone()) {
                specs.push(DesiredUserSpec {
                    username: uc.name.clone().unwrap_or_else(|| uc.secret.clone()),
                    secret: uc.secret.clone(),
                    quota_bytes: uc.quota_bytes,
                    rate_limit_up: uc.rate_limit_up,
                    rate_limit_down: uc.rate_limit_down,
                    brutal_mbps: uc.brutal_mbps,
                });
            }
        }
        for u in &l.users {
            if seen_secrets.insert(u.clone()) {
                specs.push(DesiredUserSpec {
                    username: u.clone(),
                    secret: u.clone(),
                    quota_bytes: None,
                    rate_limit_up: None,
                    rate_limit_down: None,
                    brutal_mbps: None,
                });
            }
        }
    }
    specs
}

fn build_user_account_from_spec(spec: &DesiredUserSpec) -> Arc<vp_core::UserAccount> {
    let limiter = if spec.rate_limit_up.is_some() || spec.rate_limit_down.is_some() {
        Some(Arc::new(vp_core::BandwidthLimiter::from_mbps(
            spec.rate_limit_up,
            spec.rate_limit_down,
        )))
    } else {
        None
    };
    let brutal = spec
        .brutal_mbps
        .map(|mbps| Arc::new(vp_core::BrutalPacer::from_mbps(mbps)));
    Arc::new(
        vp_core::UserAccount::new(
            spec.username.clone(),
            spec.secret.clone(),
            spec.quota_bytes,
            limiter,
        )
        .with_brutal(brutal),
    )
}

/// 热重载同步监听器多用户表：保留未变更用户的流量统计，增删改即时生效，
/// 并主动关闭已删除用户的现存连接，防止长连接继续沿用失效凭据。
fn sync_config_users(
    mgr: &vp_core::UserManager,
    conns: &ConnTable,
    old_listeners: Option<&[vp_config::ListenerCfg]>,
    new_listeners: &[vp_config::ListenerCfg],
) {
    let old_specs = old_listeners
        .map(collect_dynamic_listener_users)
        .unwrap_or_default();
    let old_by_secret: HashMap<String, DesiredUserSpec> = old_specs
        .into_iter()
        .map(|s| (s.secret.clone(), s))
        .collect();
    let new_specs = collect_dynamic_listener_users(new_listeners);
    let new_secrets: std::collections::HashSet<&str> =
        new_specs.iter().map(|s| s.secret.as_str()).collect();

    for old_secret in old_by_secret.keys() {
        if !new_secrets.contains(old_secret.as_str()) {
            if let Some(removed) = mgr.remove_user(old_secret) {
                conns.kill_by_user(&removed.username);
            }
        }
    }

    for spec in &new_specs {
        let existing = mgr.get_user(&spec.secret);
        let unchanged = existing.as_ref().is_some_and(|cur| {
            cur.username.as_ref() == spec.username
                && cur.quota_bytes == spec.quota_bytes
                && old_by_secret.get(&spec.secret) == Some(spec)
        });
        if unchanged {
            continue;
        }
        let prev_traffic = mgr
            .remove_user(&spec.secret)
            .map(|u| (u.upload.load(Relaxed), u.download.load(Relaxed)));
        let account = build_user_account_from_spec(spec);
        if let Some((up, down)) = prev_traffic {
            account.upload.store(up, Relaxed);
            account.download.store(down, Relaxed);
        }
        mgr.add_user(account);
    }
}

/// 比对新旧配置中仅启动时绑定端口/监听套接字、不支持热更新的字段
pub(crate) fn diff_restart_required_fields(
    old_cfg: &vp_config::Config,
    new_cfg: &vp_config::Config,
) -> Vec<String> {
    let mut fields = Vec::new();
    if old_cfg.resource_limits.memory_bytes != new_cfg.resource_limits.memory_bytes
        || old_cfg.resource_limits.dns_concurrency != new_cfg.resource_limits.dns_concurrency
    {
        fields.push("resource-limits".into());
    }
    if old_cfg.mixed_port != new_cfg.mixed_port {
        fields.push("mixed-port".into());
    }
    if old_cfg.port != new_cfg.port {
        fields.push("port".into());
    }
    if old_cfg.socks_port != new_cfg.socks_port {
        fields.push("socks-port".into());
    }
    if old_cfg.redir_port != new_cfg.redir_port {
        fields.push("redir-port".into());
    }
    if old_cfg.tproxy_port != new_cfg.tproxy_port {
        fields.push("tproxy-port".into());
    }
    if old_cfg.bind_address != new_cfg.bind_address {
        fields.push("bind-address".into());
    }
    if old_cfg.allow_lan != new_cfg.allow_lan {
        fields.push("allow-lan".into());
    }
    if old_cfg.external_controller != new_cfg.external_controller {
        fields.push("external-controller".into());
    }
    if old_cfg.secret != new_cfg.secret {
        fields.push("secret".into());
    }
    if old_cfg.dns.listen != new_cfg.dns.listen {
        fields.push("dns.listen".into());
    }
    if old_cfg.listeners.len() != new_cfg.listeners.len()
        || old_cfg
            .listeners
            .iter()
            .zip(new_cfg.listeners.iter())
            .any(|(a, b)| {
                !listener_non_user_fields_equal(a, b)
                    || (!is_dynamic_user_listener_kind(&b.kind)
                        && (a.users != b.users || a.user_configs != b.user_configs))
            })
    {
        fields.push("listeners".into());
    }
    if let (Some(ot), Some(nt)) = (&old_cfg.tun, &new_cfg.tun) {
        if ot.enable && nt.enable {
            let tun_changed = ot.address != nt.address
                || ot.netmask != nt.netmask
                || ot.mtu != nt.mtu
                || ot.fake_ip_range != nt.fake_ip_range
                || ot.auto_route != nt.auto_route
                || ot.auto_route_mode != nt.auto_route_mode
                || ot.route_address != nt.route_address
                || ot.route_exclude_address != nt.route_exclude_address;
            if tun_changed {
                fields.push("tun".into());
            }
        }
    }
    fields
}

/// 统一热重载提交路径（CLI/API/FFI 共用）：
/// 1. 重新装配出站、规则与 DNS Resolver（含 hosts / nameserver / fallback）；
/// 2. 同步 TUN 开关差量（失败整体回滚）；
/// 3. 原子替换 Router 与 DnsRuntimeHandle（standalone DNS 与 TUN DNS 即时生效）；
/// 4. 检测并记录需要重启才能生效的端口/监听类配置变更。
pub(crate) async fn commit_reload(
    target: &ReloadTarget<'_>,
    path: Option<PathBuf>,
    new_text: &str,
    new_fmt: Format,
    new_dir: PathBuf,
) -> Result<Vec<String>> {
    let _lock = target.background_tasks.reload.lock().await;
    commit_reload_locked(target, path, new_text, new_fmt, new_dir).await
}

async fn commit_reload_locked(
    target: &ReloadTarget<'_>,
    path: Option<PathBuf>,
    new_text: &str,
    new_fmt: Format,
    new_dir: PathBuf,
) -> Result<Vec<String>> {
    let new_cfg = parse_config_for_fmt(new_text, new_fmt)?;
    if let Err(errs) = vp_config::validate::validate(&new_cfg) {
        return Err(Error::Config(errs.join("\n")));
    }
    let old_pool = target.dns_handle.snapshot().fake_ip;
    let new_app = Box::pin(App::assemble_cfg(
        new_cfg.clone(),
        new_dir.clone(),
        false,
        false,
        None,
        old_pool.clone(),
    ))
    .await?;

    sync_tun_state(
        target.tun_runtime,
        target.router,
        target.stats,
        target.conns,
        target.dns_handle,
        &new_cfg,
    )
    .await?;

    let (old_cfg_opt, restart_fields) = {
        let old_meta = target.config_meta.read().unwrap().clone();
        if let Some(old) = old_meta {
            if let Ok(old_cfg) = parse_config_for_fmt(&old.text, old.fmt) {
                let fields = diff_restart_required_fields(&old_cfg, &new_cfg);
                (Some(old_cfg), fields)
            } else {
                (None, Vec::new())
            }
        } else {
            (None, Vec::new())
        }
    };
    sync_config_users(
        target.user_manager,
        target.conns,
        old_cfg_opt.as_ref().map(|c| c.listeners.as_slice()),
        &new_cfg.listeners,
    );

    let new_dns_snap = new_app.dns_handle.snapshot();
    let same_pool = match (&old_pool, &new_dns_snap.fake_ip) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    };
    if !same_pool {
        let mut writer = target.background_tasks.persister.lock().unwrap();
        writer.take();
        *writer = new_dns_snap.fake_ip.as_ref().map(|pool| {
            vp_dns::FakeIpPersister::start((**pool).clone(), new_dir.join(".cache/fakeip.bin"))
        });
    }
    // 热重载把 Fake-IP 关掉时，全局池必须一并清掉：否则其它入站仍会按全局池
    // 把虚拟 IP 反查成域名，等于设置没生效。
    vp_dns::set_global_fake_ip_pool(new_dns_snap.fake_ip.clone());
    target.dns_handle.swap(
        new_dns_snap.resolver.clone(),
        new_dns_snap.fake_ip.clone(),
        (*new_dns_snap.fake_ip_filter).clone(),
        new_dns_snap.ipv6,
    );
    vp_tun::clear_dns_fail_cache();
    vp_dns::flush_conn_pool();
    vp_transport::set_global_node_resolver(new_app.node_resolver.clone(), new_dns_snap.ipv6);
    vp_transport::tls::set_global_resolver(new_dns_snap.resolver);
    // 旧配置那一代的 rule-provider 刷新任务必须停掉：它们拿着旧 rules_spec /
    // 旧 providers / 旧 geosite，继续跑会把旧规则 swap 进刚换上的新 Router。
    // 代理源任务在发布配置后按名称及配置差异更新。
    target.background_tasks.abort_rule_refresh();
    {
        // An old batch must never publish its rules into the reloaded router.
        let mut active = target.router.refresh.lock().await;
        if let Some(task) = active.take() {
            task.abort();
            let _ = task.await;
        }
        target.router.swap(new_app.router.current());
        if let Some(start) = new_app.router.staged.lock().unwrap().take() {
            let task = start(Arc::downgrade(target.router));
            target
                .background_tasks
                .register_rule_refresh(vec![task.abort_handle()]);
            *active = Some(task);
        }
    }
    // 规则集/配置变了，之前嗅探缓存的域名可能已指向别的出站
    vp_core::sniff::sniff_cache_clear();

    // 日志级别也随配置热重载同步：用户改了设置只是存了配置，
    // 内核过滤器不跟着换的话，改成 trace 看不到、改成 error 还在刷 debug。
    crate::logger::set_log_level(&new_cfg.log_level);

    *target.restart_required_fields.write().unwrap() = restart_fields.clone();
    if !restart_fields.is_empty() {
        warn!(
            "热重载已应用路由与 DNS/hosts，但以下端口/监听字段变更需重启内核生效: {:?}",
            restart_fields
        );
    }

    *target.config_meta.write().unwrap() = Some(ConfigMeta {
        path,
        text: new_text.to_string(),
        fmt: new_fmt,
        base_dir: new_dir,
    });
    if let Some(app) = target
        .background_tasks
        .owner
        .get()
        .and_then(|w| w.upgrade())
    {
        app.start_background_tasks();
    }
    Ok(restart_fields)
}

fn parse_config_for_fmt(text: &str, fmt: Format) -> Result<vp_config::Config> {
    match fmt {
        Format::Dsl => {
            let ir = vp_dsl::parse(text).map_err(Error::Config)?;
            Ok(vp_config::Config::from(ir))
        }
        Format::Yaml | Format::Json => {
            vp_config::parse(text, fmt).map_err(|e| Error::Config(format!("{e}")))
        }
    }
}

impl App {
    /// 从纯净统一中间表示 VpIr 直接装配并启动运行时
    pub async fn start_from_ir(
        ir: vp_ir::VpIr,
        base_dir: &Path,
        start_listeners: bool,
    ) -> Result<Arc<App>> {
        let cfg = vp_config::Config::from(ir);
        if let Err(errs) = vp_config::validate::validate(&cfg) {
            return Err(Error::Config(format!(
                "IR 配置校验失败:\n  - {}",
                errs.join("\n  - ")
            )));
        }
        let app = Self::assemble_cfg(
            cfg,
            base_dir.to_path_buf(),
            start_listeners,
            true,
            None,
            None,
        )
        .await?;
        if start_listeners {
            app.start_background_tasks();
        }
        Ok(app)
    }

    async fn assemble(
        text: String,
        fmt: Format,
        base_dir: PathBuf,
        start_listeners: bool,
        install_globals: bool,
        config_path: Option<std::path::PathBuf>,
        tun_fd: Option<i32>,
    ) -> Result<Arc<App>> {
        let mut cfg = parse_config_for_fmt(&text, fmt)?;
        if let Some(fd) = tun_fd {
            let mut tun = cfg.tun.take().unwrap_or_default();
            tun.enable = true;
            tun.fd = Some(fd);
            cfg.tun = Some(tun);
        }
        if let Err(errs) = vp_config::validate::validate(&cfg) {
            return Err(Error::Config(format!(
                "配置校验失败:\n  - {}",
                errs.join("\n  - ")
            )));
        }
        let meta = ConfigMeta {
            path: config_path,
            text,
            fmt,
            base_dir: base_dir.clone(),
        };
        Self::assemble_cfg(
            cfg,
            base_dir,
            start_listeners,
            install_globals,
            Some(meta),
            None,
        )
        .await
    }

    async fn assemble_cfg(
        cfg: vp_config::Config,
        base_dir: PathBuf,
        start_listeners: bool,
        install_globals: bool,
        initial_meta: Option<ConfigMeta>,
        prior_pool: Option<Arc<vp_dns::FakeIpPool>>,
    ) -> Result<Arc<App>> {
        let t_start = std::time::Instant::now();
        RULE_LOAD_MS.store(-2, Relaxed);
        RULE_CACHE_HITS.store(0, Relaxed);
        RULE_FETCHES.store(0, Relaxed);
        MIRROR_SOURCES.store(0, Relaxed);
        RULE_COMPILE_MS.store(-2, Relaxed);
        CACHE_READ_US.store(0, Relaxed);
        CACHE_PARSE_US.store(0, Relaxed);
        REMOTE_RULES.store(
            cfg.rule_providers
                .values()
                .filter(|p| p.url.is_some())
                .count() as i64,
            Relaxed,
        );
        REMOTE_GEO.store(
            [&cfg.geosite_url, &cfg.geoip_url, &cfg.asn_url]
                .iter()
                .filter(|url| url.is_some())
                .count() as i64,
            Relaxed,
        );

        if install_globals && let Some(tuning) = &cfg.tuning {
            let rcv = tuning.so_rcvbuf.or(tuning.socket_buffer_size).unwrap_or(0);
            let snd = tuning.so_sndbuf.or(tuning.socket_buffer_size).unwrap_or(0);
            let nodelay = tuning.tcp_nodelay;
            let ka_secs = tuning.tcp_keepalive_secs.unwrap_or(60);
            vp_transport::set_global_tuning(
                rcv,
                snd,
                nodelay,
                ka_secs,
                tuning.tcp_bbr,
                tuning.tcp_fast_open,
                tuning.reuse_port,
            );
        }

        if let Some(mark) = cfg.routing_mark {
            if install_globals {
                vp_transport::set_routing_mark(mark);
            }
        } else if install_globals {
            vp_transport::set_routing_mark(0);
        }
        if cfg.interface_name.is_some() {
            if install_globals {
                vp_transport::set_bind_interface_name(cfg.interface_name.clone());
            }
        } else if install_globals {
            vp_transport::set_bind_interface_name(None);
        }

        let (geosite, geoip, asn) = tokio::join!(
            load_geosite(&base_dir, cfg.geosite_url.as_deref()),
            load_geoip(&base_dir, cfg.geoip_url.as_deref()),
            load_asn(&base_dir, cfg.asn_url.as_deref()),
        );
        if install_globals {
            if let Some(ref db) = geosite {
                vp_dns::set_global_geosite_db(Some(Arc::new(db.clone())));
            }
        }
        let t_geoip = t_start.elapsed();

        // 全局统一 Fake-IP 池：供独立 dns.listen、TUN 数据面以及 redir/tproxy/mixed/socks5/udp 全入站共享反查。
        // 是否建池只看 DNS 的 Fake-IP 开关，不能掺入 tun.enable ——
        // Android 的 TUN 恒为启用，用户关闭 Fake-IP 后仍建池会让 TUN DNS 继续返回虚拟 IP。
        let fake_ip_enabled = cfg.dns.fake_ip_enabled();
        let global_fake_pool = if fake_ip_enabled {
            let range = cfg
                .dns
                .fake_ip_range
                .as_deref()
                .or_else(|| cfg.tun.as_ref().map(|t| t.fake_ip_range.as_str()))
                .unwrap_or("198.18.0.0/16");
            let next = vp_dns::FakeIpPool::new(range)
                .ok_or_else(|| Error::Config("invalid fake-ip range".into()))?;
            Some(
                prior_pool
                    .filter(|old| old.same_range(&next))
                    .unwrap_or_else(|| Arc::new(next)),
            )
        } else {
            None
        };
        if install_globals {
            vp_dns::set_global_fake_ip_pool(global_fake_pool.clone());
        }

        let background_tasks = BackgroundTasks::new();
        if start_listeners && let Some(ref pool) = global_fake_pool {
            *background_tasks.persister.lock().unwrap() = Some(vp_dns::FakeIpPersister::start(
                (**pool).clone(),
                base_dir.join(".cache/fakeip.bin"),
            ));
        }

        // 解析静态 hosts 映射表
        let mut hosts_map: HashMap<String, Vec<std::net::IpAddr>> = HashMap::new();
        for (domain, ip_strs) in &cfg.hosts {
            let ips: Vec<std::net::IpAddr> = ip_strs
                .iter()
                .filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok())
                .collect();
            if !ips.is_empty() {
                hosts_map.insert(domain.clone(), ips);
            }
        }

        let dns = Arc::new(
            if cfg.dns.enable {
                // 缓存开关从这里一路下传到主解析器与 policy 子解析器：
                // 以前 UI 关了"DNS 缓存"内核照样缓存，等于设置没生效。
                let cache_enabled = cfg.dns.cache_enabled();
                let base_resolver = Resolver::build(
                    cfg.dns.nameserver.clone(),
                    cfg.dns.fallback.clone(),
                    Vec::new(),
                    cfg.dns.fallback_filter.as_ref().map(|ff| {
                        vp_dns::compile_fallback_filter(ff, geosite.as_ref(), geoip.as_ref())
                    }),
                )
                .with_cache_enabled(cache_enabled);
                // independent-cache=false 时所有 policy 子解析器与主解析器共用缓存表。
                let shared_cache =
                    (!cfg.dns.independent_cache()).then(|| base_resolver.cache_arc());
                let policies = vp_dns::compile_nameserver_policy_with(
                    &cfg.dns.nameserver_policy,
                    geosite.as_ref(),
                    shared_cache,
                    cache_enabled,
                );
                base_resolver
                    .with_policies(policies)
                    .with_default_nameservers(cfg.dns.default_nameserver.clone())
                    .with_respect_rules(cfg.dns.respect_rules)
            } else {
                Resolver::system()
            }
            .with_hosts(hosts_map)
            .with_fake_ip(global_fake_pool.clone()),
        );
        let node_resolver = if cfg.dns.enable && !cfg.dns.proxy_server_nameserver.is_empty() {
            Arc::new(
                Resolver::new(cfg.dns.proxy_server_nameserver.clone())
                    .with_default_nameservers(cfg.dns.default_nameserver.clone())
                    .with_cache_enabled(cfg.dns.cache_enabled()),
            )
        } else {
            dns.clone()
        };
        let t_dns = t_start.elapsed();
        let dns_handle = Arc::new(vp_dns::DnsRuntimeHandle::new(
            dns.clone(),
            global_fake_pool.clone(),
            cfg.dns.fake_ip_filter.clone(),
            cfg.dns.is_ipv6(cfg.ipv6),
        ));
        if install_globals {
            // 节点自身的域名拨号优先使用 proxy-server-nameserver（不走 respect-rules，防代理环路），
            // 否则退回主解析器（内建 IN_DNS_DIAL 重入保护）。
            // 即使处于纯测速（start_listeners=false）模式也必须注入，否则 OS 解析会返回 host TUN Fake-IP (198.18.x.x) 导致全部节点超时。
            vp_transport::set_global_node_resolver(
                node_resolver.clone(),
                cfg.dns.is_ipv6(cfg.ipv6),
            );
            // ECH（ech-opts）的 HTTPS(type65) 记录查询也走全局解析器
            vp_transport::tls::set_global_resolver(dns.clone());
        }
        let deps = OutboundDeps {
            dns: dns.clone(),
            ipv6: cfg.ipv6,
        };

        // 出站表
        let mut outbounds: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        outbounds.insert(
            "DIRECT".into(),
            Arc::new(vp_protocol::DirectOutbound::new(dns.clone(), cfg.ipv6)) as Arc<dyn Outbound>,
        );
        outbounds.insert("REJECT".into(), Arc::new(vp_protocol::RejectOutbound));
        for p in &cfg.proxies {
            let ob = build_outbound(p, &deps)
                .map_err(|e| Error::Config(format!("节点 {:?}: {e}", p.name)))?;
            outbounds.insert(p.name.clone(), ob);
        }

        // 代理集合提供者 (proxy-providers)
        let (proxy_providers, _proxy_provider_texts) =
            load_proxy_providers(&cfg, &base_dir).await?;
        for plist in proxy_providers.values() {
            for p in plist {
                let ob = build_outbound(p, &deps)
                    .map_err(|e| Error::Config(format!("节点 {:?}: {e}", p.name)))?;
                outbounds.insert(p.name.clone(), ob);
            }
        }
        let outbound_names: Vec<String> = outbounds.keys().cloned().collect();

        // 规则
        let rule_start = std::time::Instant::now();
        RULE_LOAD_MS.store(-1, Relaxed);
        let providers = load_providers(&cfg, &base_dir).await;
        RULE_LOAD_MS.store(rule_start.elapsed().as_millis() as i64, Relaxed);
        let providers = providers?;
        let compile_start = std::time::Instant::now();
        RULE_COMPILE_MS.store(-1, Relaxed);
        let known: std::collections::HashSet<String> = outbound_names
            .into_iter()
            .chain(cfg.proxy_groups.iter().map(|g| g.name.clone()))
            .collect();
        // 编译输入：已解析规则集共享 Arc，编译阶段不再重复解析
        let providers_map = provider_map(&providers);
        let rules = {
            let is_known = |t: &str| known.contains(t) || vp_config::is_builtin(t);
            let env = CompileEnv {
                is_known_target: &is_known,
                geosite: &geosite,
                geoip: &geoip,
                asn: &asn,
                providers: &providers_map,
                sub_rules: &cfg.sub_rules,
            };
            vp_rule::compile(&cfg.rules, &env).map_err(|errs| {
                Error::Config(format!("规则编译失败:\n  - {}", errs.join("\n  - ")))
            })?
        };
        RULE_COMPILE_MS.store(compile_start.elapsed().as_millis() as i64, Relaxed);
        let t_rules = t_start.elapsed();
        tracing::info!(
            "assemble 阶段耗时: geo={:?}, dns={:?}, rules={:?}",
            t_geoip,
            t_dns - t_geoip,
            t_rules - t_dns
        );

        let mut group_specs = Vec::new();
        for g in &cfg.proxy_groups {
            let mut gs = group_spec(g);
            let filter_re = g.filter.as_ref().and_then(|f| regex::Regex::new(f).ok());
            let exclude_re = g
                .exclude_filter
                .as_ref()
                .and_then(|ef| regex::Regex::new(ef).ok());

            // 1. 若配置了 filter / exclude_filter 且有静态 proxies 成员，按规则筛选非内置出站节点
            if (filter_re.is_some() || exclude_re.is_some()) && !g.proxies.is_empty() {
                gs.members.retain(|m| {
                    if vp_config::is_builtin(m) {
                        return true;
                    }
                    let match_filter = filter_re.as_ref().is_none_or(|re| re.is_match(m));
                    let match_exclude = exclude_re.as_ref().is_some_and(|re| re.is_match(m));
                    match_filter && !match_exclude
                });
            }

            // 2. 解析外部 proxy-providers (use) 并执行动态正则过滤
            for u in &g.r#use {
                if let Some(plist) = proxy_providers.get(u) {
                    for p in plist {
                        let match_filter = filter_re.as_ref().is_none_or(|re| re.is_match(&p.name));
                        let match_exclude =
                            exclude_re.as_ref().is_some_and(|re| re.is_match(&p.name));
                        if match_filter && !match_exclude && !gs.members.contains(&p.name) {
                            gs.members.push(p.name.clone());
                        }
                    }
                }
            }
            group_specs.push(gs);
        }

        // 收集节点声明的 dialer-proxy / detour
        let mut dialers = HashMap::new();
        for p in &cfg.proxies {
            if let Some(ref d) = p.dialer_proxy {
                dialers.insert(p.name.clone(), d.clone());
            }
        }
        for plist in proxy_providers.values() {
            for p in plist {
                if let Some(ref d) = p.dialer_proxy {
                    dialers.insert(p.name.clone(), d.clone());
                }
            }
        }

        let router = InnerRouter::build(RouterSpec {
            outbounds,
            groups: group_specs,
            dialers,
            rules,
            mode: cfg.mode,
            dns: dns.clone(),
            ipv6: cfg.ipv6,
            start_health_checks: start_listeners,
        })?;
        router.set_unified_delay(cfg.unified_delay_enabled());

        let router_handle = Arc::new(RouterHandle::new(router));
        // 绑定路由器 DNS 出站拨号器：`dns.respect-rules: true` 或 `#PROXY` 等 `#detour` 片段
        // 均经由路由器选路或指定出站建立 DoH/DoT/TCP 上游连接（使用 Weak 避免 App 析构环引用）。
        {
            let router_weak = Arc::downgrade(&router_handle);
            let dns_dialer: vp_dns::DnsDialFn = Arc::new(move |dst, explicit_detour| {
                let router_weak = router_weak.clone();
                Box::pin(async move {
                    let router = router_weak
                        .upgrade()
                        .ok_or_else(|| Error::Other("router dropped".into()))?;
                    let sess = vp_core::Session::new_tcp(Arc::from("dns"), None, dst.clone());
                    let outbound = if let Some(ref target) = explicit_detour {
                        router
                            .current()
                            .outbound(target)
                            .ok_or_else(|| Error::Config(format!("DNS 出站 {target:?} 不存在")))?
                    } else {
                        router.pick(&sess).await.outbound
                    };
                    let stream = outbound.connect_stream(&sess, &dst).await?;
                    Ok(Box::new(stream) as vp_dns::BoxedDnsStream)
                })
            });
            dns.set_dialer(dns_dialer);
        }
        let stats = Arc::new(Stats::default());
        // 连接资源预算（审计报告任务2）：缺省不限，配置后生效
        stats.conn_budget.configure(vp_common::ResourceLimits {
            max_connections: cfg.resource_limits.max_connections,
            max_connections_per_inbound: cfg.resource_limits.max_connections_per_inbound,
        });
        if start_listeners {
            let bytes = cfg.resource_limits.memory_bytes.unwrap_or(0);
            vp_common::budget::configure(bytes);
            vp_common::budget::configure_share(vp_common::ResourceKind::Dns, bytes / 8);
            vp_tun::set_dns_concurrency(cfg.resource_limits.dns_concurrency.unwrap_or(64) as usize);
        }
        let conns = Arc::new(ConnTable::new());
        let user_manager = Arc::new(vp_core::UserManager::new());

        // 规则提供者定时后台更新任务：抓取与编译解耦。
        // 各 provider 只负责按自身上报间隔抓取并投递结果，由单个协调任务在短窗口内
        // 合并成一批：只解析变化的规则集、只编译一次、全部成功后一次替换路由。
        // 句柄统一登记在 background_tasks，热重载时整代换代（abort 旧的再重建）。
        if providers.values().any(|p| p.interval > 0) {
            let sources = cfg.rule_providers.clone();
            let providers_state: ProviderState = Arc::new(RwLock::new(providers));
            let rules_spec = cfg.rules.clone();
            let sub_rules = cfg.sub_rules.clone();
            let known = known.clone();
            let geosite = geosite.clone();
            let geoip = geoip.clone();
            let asn = asn.clone();
            let start: StartRefresh = Box::new(move |weak| {
                let (tx, mut rx) = tokio::sync::mpsc::channel(3);
                spawn_provider_fetchers(&sources, &providers_state, tx);
                tokio::spawn(async move {
                    while let Some(first) = rx.recv().await {
                        let batch = collect_refreshes(first, &mut rx).await;
                        let Some(router) = weak.upgrade() else { break };
                        apply_provider_batch(
                            batch,
                            &providers_state,
                            &router,
                            &rules_spec,
                            &sub_rules,
                            &known,
                            &geosite,
                            &geoip,
                            &asn,
                        )
                        .await;
                    }
                })
            });
            if start_listeners {
                let task = start(Arc::downgrade(&router_handle));
                background_tasks.register_rule_refresh(vec![task.abort_handle()]);
                *router_handle.refresh.lock().await = Some(task);
            } else {
                *router_handle.staged.lock().unwrap() = Some(start);
            }
        }

        // 入站
        let mut listen_ports = Vec::new();
        let mut port_redirect_guards = Vec::new();
        let mut tun_runtime_opt: Option<TunRuntime> = None;
        let tun_status: Arc<RwLock<TunStatus>>;
        let dns_status: Arc<RwLock<DnsStatus>>;
        if start_listeners {
            let bind = if cfg.allow_lan {
                if cfg.bind_address == "*" {
                    "0.0.0.0".to_string()
                } else {
                    cfg.bind_address.clone()
                }
            } else {
                "127.0.0.1".to_string()
            };
            let inb_ctx = InboundCtx {
                router: router_handle.clone(),
                stats: stats.clone(),
                conns: conns.clone(),
            };

            // 全局敲门门禁服务与全局 InboundGate
            let global_knock_gate = if let Some(ref kc) = cfg.knock {
                let k = Arc::new(vp_core::KnockGate::new(
                    &kc.secret,
                    std::time::Duration::from_secs(kc.timeout_secs.unwrap_or(60)),
                ));
                match k.clone().spawn_listener(&bind, kc.port).await {
                    Ok(bound_port) => {
                        info!(
                            "全局 knock 监听 UDP {bind}:{bound_port} (window: {}s)",
                            kc.timeout_secs.unwrap_or(60)
                        );
                    }
                    Err(e) => {
                        warn!("全局端口敲门服务启动失败: {e}");
                    }
                }
                Some(k)
            } else {
                None
            };

            let global_gate = compile_inbound_gate(
                &cfg.allow_geoip,
                &cfg.block_geoip,
                &cfg.allow_asn,
                &cfg.block_asn,
                global_knock_gate.clone(),
                cfg.rrl.as_ref(),
                geoip.as_ref(),
                asn.as_ref(),
            );

            for (kind, port, tag) in [
                (InboundKind::Mixed, cfg.mixed_port, "mixed"),
                (InboundKind::Http, cfg.port, "http"),
                (InboundKind::Socks5, cfg.socks_port, "socks5"),
            ] {
                if let Some(p) = port {
                    let inb =
                        build_inbound_with_gate(kind, bind.clone(), p, tag, global_gate.clone());
                    let bound = inb.clone().start(inb_ctx.clone()).await?;
                    info!("{tag} 监听 {bind}:{bound}");
                    listen_ports.push((tag.to_string(), bound));
                }
            }

            // redir 透明代理（仅 Linux；非 Linux 明确报错但不阻断启动）
            if let Some(p) = cfg.redir_port {
                let inb: Arc<dyn vp_core::Inbound> =
                    Arc::new(vp_protocol::redir::RedirInbound::new(&bind, p, "redir"));
                match inb.clone().start(inb_ctx.clone()).await {
                    Ok(bound) => {
                        info!("redir 监听 {bind}:{bound}");
                        listen_ports.push(("redir".to_string(), bound));
                    }
                    Err(e) => {
                        warn!("redir 未启用: {e}");
                    }
                }
            }

            // tproxy 透明代理（仅 Linux 支持 TCP+UDP 透明代理与 IP_TRANSPARENT 辅助控制报文）
            if let Some(p) = cfg.tproxy_port {
                let inb: Arc<dyn vp_core::Inbound> =
                    Arc::new(vp_protocol::tproxy::TproxyInbound::new(&bind, p, "tproxy"));
                match inb.clone().start(inb_ctx.clone()).await {
                    Ok(bound) => {
                        info!("tproxy 监听 {bind}:{bound}");
                        listen_ports.push(("tproxy".to_string(), bound));
                    }
                    Err(e) => {
                        warn!("tproxy 未启用: {e}");
                    }
                }
            }

            // 协议服务端入站（listeners）
            for l in &cfg.listeners {
                let knock_gate = if let Some(ref kc) = l.knock {
                    let k = Arc::new(vp_core::KnockGate::new(
                        &kc.secret,
                        std::time::Duration::from_secs(kc.timeout_secs.unwrap_or(60)),
                    ));
                    match k.clone().spawn_listener(&bind, kc.port).await {
                        Ok(bound_port) => {
                            info!(
                                "listener [{}] 独立 knock 监听 UDP {bind}:{bound_port} (window: {}s)",
                                l.name,
                                kc.timeout_secs.unwrap_or(60)
                            );
                        }
                        Err(e) => {
                            warn!("listener {} 端口敲门服务启动失败: {e}", l.name);
                        }
                    }
                    Some(k)
                } else {
                    global_knock_gate.clone()
                };

                let allow_geo = if !l.allow_geoip.is_empty() {
                    &l.allow_geoip
                } else {
                    &cfg.allow_geoip
                };
                let block_geo = if !l.block_geoip.is_empty() {
                    &l.block_geoip
                } else {
                    &cfg.block_geoip
                };
                let allow_asn = if !l.allow_asn.is_empty() {
                    &l.allow_asn
                } else {
                    &cfg.allow_asn
                };
                let block_asn = if !l.block_asn.is_empty() {
                    &l.block_asn
                } else {
                    &cfg.block_asn
                };
                let rrl_cfg = l.rrl.as_ref().or(cfg.rrl.as_ref());

                let gate = compile_inbound_gate(
                    allow_geo,
                    block_geo,
                    allow_asn,
                    block_asn,
                    knock_gate,
                    rrl_cfg,
                    geoip.as_ref(),
                    asn.as_ref(),
                );

                let inb: Arc<dyn vp_core::Inbound> =
                    match build_listener(l, user_manager.clone(), gate) {
                        Ok(i) => i,
                        Err(e) => {
                            warn!("listener {:?} 构建失败: {e}", l.name);
                            continue;
                        }
                    };
                match inb.clone().start(inb_ctx.clone()).await {
                    Ok(bound) => {
                        info!("listener {} [{}] 监听 {bind}:{bound}", l.name, l.kind);
                        listen_ports.push((l.name.clone(), bound));
                        if let Some(port_spec) = l.ports.as_deref() {
                            match vp_tun::port_redirect::IptablesPortRedirectGuard::setup(
                                &l.name, port_spec, bound, cfg.ipv6,
                            ) {
                                Ok(guard) => {
                                    port_redirect_guards.push(guard);
                                }
                                Err(e) => {
                                    warn!(
                                        "listener [{}] 配置 iptables 端口重定向失败: {e}",
                                        l.name
                                    );
                                }
                            }
                        }
                    }
                    Err(e) => warn!("listener {:?} 启动失败: {e}", l.name),
                }
            }

            let mut dns_st = DnsStatus::default();
            // 独立 DNS 服务端：只要配置了 dns.listen（例如 "0.0.0.0:53" 或 ":53"），
            // 无论是否启用 TUN，均作为独立 DNS 服务对外监听并提供智能分流/解析
            if let Some(listen_str) = &cfg.dns.listen {
                dns_st.enabled = true;
                dns_st.listen = Some(listen_str.clone());
                match parse_dns_listen(listen_str, &bind) {
                    Ok(listen_addr) => {
                        let dns_srv = vp_dns::DnsServer::new_live(listen_addr, dns_handle.clone());

                        match dns_srv.spawn_handle().await {
                            Ok((bound, _handle)) => {
                                info!(
                                    "dns 独立服务端监听 {bound} (enhanced-mode: {:?})",
                                    cfg.dns.enhanced_mode
                                );
                                listen_ports.push(("dns".to_string(), bound.port()));
                                dns_st.running = true;
                            }
                            Err(e) => {
                                let err_msg = format!("dns.listen 监听 {listen_addr} 失败: {e}");
                                tracing::error!("{err_msg}");
                                dns_st.error = Some(err_msg.clone());
                                if cfg.tun.as_ref().and_then(|t| t.strict).unwrap_or(false)
                                    || std::env::var("VPCORE_STRICT")
                                        .map(|v| v == "1" || v == "true")
                                        .unwrap_or(false)
                                {
                                    return Err(Error::Other(err_msg));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let err_msg = format!("dns.listen 解析失败: {e}");
                        tracing::error!("{err_msg}");
                        dns_st.error = Some(err_msg.clone());
                        if cfg.tun.as_ref().and_then(|t| t.strict).unwrap_or(false)
                            || std::env::var("VPCORE_STRICT")
                                .map(|v| v == "1" || v == "true")
                                .unwrap_or(false)
                        {
                            return Err(Error::Config(err_msg));
                        }
                    }
                }
            }

            let mut tun_st = TunStatus::default();
            // TUN 模式
            // Keep the full TUN DNS settings during preparation, but never
            // open a device on Android without a VpnService descriptor.
            if let Some(tun_cfg) = cfg
                .tun
                .as_ref()
                .filter(|tun| !cfg!(target_os = "android") || tun.fd.is_some())
            {
                tun_st.enabled = tun_cfg.enable;
                if tun_cfg.enable {
                    let ctx = InboundCtx {
                        router: router_handle.clone(),
                        stats: stats.clone(),
                        conns: conns.clone(),
                    };
                    match start_tun_runtime(&cfg, dns_handle.clone(), ctx).await {
                        Ok(rt) => {
                            tun_st.running = true;
                            tun_st.device = Some("vpcore-tun".into());
                            tun_st.dns_hijack = true;
                            tun_st.auto_route = tun_cfg.auto_route;
                            tun_runtime_opt = Some(rt);
                        }
                        Err(e) => {
                            let err_msg = format!("TUN 启动失败（需要管理员权限）: {e}");
                            tracing::error!("{err_msg}");
                            tun_st.error = Some(err_msg.clone());
                            if tun_cfg.strict.unwrap_or(false)
                                || std::env::var("VPCORE_STRICT")
                                    .map(|v| v == "1" || v == "true")
                                    .unwrap_or(false)
                            {
                                return Err(Error::Other(err_msg));
                            }
                        }
                    }
                }
            }
            tun_status = Arc::new(RwLock::new(tun_st));
            dns_status = Arc::new(RwLock::new(dns_st));
        } else {
            tun_status = Arc::new(RwLock::new(TunStatus::default()));
            dns_status = Arc::new(RwLock::new(DnsStatus::default()));
        }

        let config_meta = Arc::new(RwLock::new(initial_meta));

        // TUN 运行时：App 与外部控制器共享同一份（热重载差量同步用）
        let tun_runtime = Arc::new(RwLock::new(tun_runtime_opt));
        let restart_required_fields = Arc::new(RwLock::new(Vec::new()));

        // 控制器
        let controller = cfg.external_controller.clone();
        if let Some(addr) = &controller {
            if start_listeners {
                let app_ref = api::ApiState {
                    router: router_handle.clone(),
                    stats: stats.clone(),
                    conns: conns.clone(),
                    secret: cfg.secret.clone().filter(|s| !s.is_empty()),
                    config_meta: config_meta.clone(),
                    tun_runtime: tun_runtime.clone(),
                    tun_status: tun_status.clone(),
                    dns_status: dns_status.clone(),
                    dns: dns.clone(),
                    dns_handle: dns_handle.clone(),
                    restart_required_fields: restart_required_fields.clone(),
                    user_manager: user_manager.clone(),
                    background_tasks: background_tasks.clone(),
                };
                let listener = tokio::net::TcpListener::bind(&addr).await?;
                api::spawn_on(listener, Arc::new(app_ref));
                info!("外部控制器 http://{addr}");
            }
        }

        let app = App {
            router: router_handle,
            stats,
            conns,
            listen_ports,
            controller,
            config_meta,
            tun_runtime,
            tun_status,
            dns_status,
            dns,
            node_resolver,
            dns_handle,
            restart_required_fields,
            user_manager,
            port_redirect_guards: Arc::new(RwLock::new(port_redirect_guards)),
            background_tasks,
        };
        Ok(Arc::new(app))
    }

    /// 全组或指定节点测速（CLI test 用，支持自定义 URL、超时与节点过滤，返回名称与延迟结果）
    pub async fn url_test_custom(
        &self,
        url_override: Option<&str>,
        timeout_dur: std::time::Duration,
        node_filter: Option<&str>,
    ) -> std::collections::BTreeMap<String, Option<u32>> {
        let router = self.router.current();
        let groups = router.groups();

        // 收集待测速目标：若指定了 node_filter，则仅测试该节点；否则收集所有底层节点
        let mut targets: Vec<String> = Vec::new();
        if let Some(target) = node_filter {
            targets.push(target.to_string());
        } else {
            let mut seen = std::collections::HashSet::new();
            for g in groups.values() {
                for m in g.member_names() {
                    if router.outbound(m).is_some() && seen.insert(m.to_string()) {
                        targets.push(m.to_string());
                    }
                }
            }
            if targets.is_empty() {
                targets = router.outbounds().keys().cloned().collect();
            }
        }

        let test_url = url_override
            .or_else(|| groups.values().next().map(|g| g.test_url()))
            .unwrap_or("http://www.gstatic.com/generate_204");

        // 并发受限的探测工作池：节点数再多也只是固定 32 路并发，
        // 单节点超时不变（#测速并发与超时优化）
        const TEST_WORKERS: usize = vp_router::group::PROBE_WORKERS;
        let queue = Arc::new(std::sync::Mutex::new(targets.into_iter()));
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..TEST_WORKERS.min(queue.lock().map(|q| q.len()).unwrap_or(0)) {
            let queue = queue.clone();
            let r_clone = router.clone();
            let url = test_url.to_string();
            set.spawn(async move {
                let mut out = Vec::new();
                loop {
                    let next = {
                        let mut q = queue.lock().unwrap();
                        q.next()
                    };
                    let Some(target) = next else { break };
                    let res = r_clone
                        .url_test_node_with_timeout(&target, &url, timeout_dur)
                        .await;
                    out.push((target, res.ok()));
                }
                out
            });
        }

        let mut results = std::collections::BTreeMap::new();
        while let Some(res) = set.join_next().await {
            if let Ok(items) = res {
                for (target, delay) in items {
                    results.insert(target, delay);
                }
            }
        }
        results
    }

    /// 全组测速（CLI test 用）
    pub async fn url_test_all_groups(&self) {
        let _ = self
            .url_test_custom(None, std::time::Duration::from_secs(5), None)
            .await;
        let router = self.router.current();
        let groups = router.groups();
        if groups.is_empty() {
            println!("没有可测速的策略组");
            return;
        }
        for (name, g) in groups {
            println!("组 {name} [{}]:", g.ty().as_str());
            for (member, delay, alive) in g.member_states() {
                match delay {
                    Some(ms) if alive => println!("  {member:<24} {ms:>5} ms"),
                    _ => println!("  {member:<24} 失败"),
                }
            }
        }
    }

    /// 启动 proxy-providers 后台定时自动刷新任务
    pub fn start_background_tasks(self: &Arc<Self>) {
        let meta = match self.config_meta.read().unwrap().clone() {
            Some(m) => m,
            None => return,
        };
        let cfg = match parse_config_for_fmt(&meta.text, meta.fmt) {
            Ok(c) => c,
            Err(_) => return,
        };
        let app_weak = Arc::downgrade(self);
        let _ = self.background_tasks.owner.set(app_weak.clone());
        let mut jobs = self.background_tasks.proxy_handles.lock().unwrap();
        let mut keep = std::collections::HashSet::new();
        for (name, p) in cfg.proxy_providers {
            if let Some(url) = p.url {
                let interval = p.interval.unwrap_or(0);
                if interval > 0 {
                    let name = name.clone();
                    let filter = p.filter.clone();
                    let cache_path = p
                        .path
                        .as_ref()
                        .map(|p| meta.base_dir.join(p))
                        .unwrap_or_else(|| {
                            meta.base_dir.join(".cache").join(format!("{name}.yaml"))
                        });
                    let spec = (url.clone(), cache_path.clone(), interval, filter.clone());
                    keep.insert(name.clone());
                    if jobs
                        .get(&name)
                        .is_some_and(|(old, h)| old == &spec && !h.is_finished())
                    {
                        continue;
                    }
                    if let Some((_, old)) = jobs.remove(&name) {
                        old.abort();
                    }
                    let job_name = name.clone();
                    let app_weak = app_weak.clone();

                    let handle = tokio::spawn(async move {
                        let mut ticker =
                            tokio::time::interval(std::time::Duration::from_secs(interval.max(1)));
                        ticker.tick().await; // 消耗初始即刻 tick
                        loop {
                            ticker.tick().await;
                            let app = match app_weak.upgrade() {
                                Some(a) => a,
                                None => break, // App 实例已释放，终止任务
                            };
                            let u = url.clone();
                            let fetch_res = tokio::task::spawn_blocking(move || {
                                fetch_remote_provider(&u, "vpcore/proxy-provider")
                            })
                            .await;
                            match fetch_res {
                                Ok(Ok(new_text)) => {
                                    if let Err(e) = vp_protocol::sub::parse_provider_proxies(
                                        &new_text,
                                        filter.as_deref(),
                                    ) {
                                        warn!("proxy-provider {name} 定时拉取内容校验未通过: {e}");
                                        continue;
                                    }
                                    // A removed job waiting here is cancelled before it can publish.
                                    let _guard = app.background_tasks.reload.lock().await;
                                    if !app
                                        .background_tasks
                                        .proxy_handles
                                        .lock()
                                        .unwrap()
                                        .get(&name)
                                        .is_some_and(|(_, h)| h.id() == tokio::task::id())
                                    {
                                        break;
                                    }
                                    let is_unchanged = tokio::fs::read_to_string(&cache_path)
                                        .await
                                        .ok()
                                        .as_deref()
                                        == Some(&new_text);
                                    if is_unchanged {
                                        tracing::debug!(
                                            "proxy-provider {name} 内容未发生变更，跳过写入与重载"
                                        );
                                        continue;
                                    }
                                    if let Some(parent) = cache_path.parent() {
                                        let _ = tokio::fs::create_dir_all(parent).await;
                                    }
                                    if let Err(e) = tokio::fs::write(&cache_path, &new_text).await {
                                        warn!("proxy-provider {name} cache write failed: {e}");
                                        continue;
                                    }
                                    if let Err(e) = app.reload_locked().await {
                                        warn!("proxy-provider {name} 重载失败: {e}");
                                    } else {
                                        info!(
                                            "proxy-provider {name} 定时刷新完成，节点与路由已平滑替换"
                                        );
                                    }
                                }
                                Ok(Err(e)) => warn!("proxy-provider {name} 定时拉取失败: {e}"),
                                Err(e) => warn!("proxy-provider {name} 任务异常: {e}"),
                            }
                        }
                    });
                    jobs.insert(job_name, (spec, handle.abort_handle()));
                }
            }
        }
        jobs.retain(|name, (_, task)| {
            if keep.contains(name) {
                return true;
            }
            task.abort();
            false
        });
    }
}

fn populate_user_manager(
    mgr: &vp_core::UserManager,
    user_configs: &[vp_config::UserConfig],
    plain_users: &[String],
) {
    for uc in user_configs {
        let limiter = if uc.rate_limit_up.is_some() || uc.rate_limit_down.is_some() {
            Some(Arc::new(vp_core::BandwidthLimiter::from_mbps(
                uc.rate_limit_up,
                uc.rate_limit_down,
            )))
        } else {
            None
        };
        let username = uc.name.clone().unwrap_or_else(|| uc.secret.clone());
        let brutal = uc
            .brutal_mbps
            .map(|mbps| Arc::new(vp_core::BrutalPacer::from_mbps(mbps)));
        let account = Arc::new(
            vp_core::UserAccount::new(username, uc.secret.clone(), uc.quota_bytes, limiter)
                .with_brutal(brutal),
        );
        mgr.add_user(account);
    }
    for u in plain_users {
        if mgr.get_user(u).is_none() {
            let account = Arc::new(vp_core::UserAccount::new(u.clone(), u.clone(), None, None));
            mgr.add_user(account);
        }
    }
}

fn parse_ports_list(s: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if let Some((start, end)) = part.split_once('-') {
            if let (Ok(s), Ok(e)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                for p in s..=e {
                    out.push(p);
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            out.push(p);
        }
    }
    out
}

/// 编译入站安全门禁（GeoIP / ASN 白黑名单、端口敲门与 UDP RRL 速率限制）
#[allow(clippy::too_many_arguments)]
pub fn compile_inbound_gate(
    allow_geoip: &[String],
    block_geoip: &[String],
    allow_asn: &[u32],
    block_asn: &[u32],
    knock: Option<Arc<vp_core::KnockGate>>,
    rrl_cfg: Option<&vp_config::RrlConfig>,
    geoip: Option<&vp_rule::GeoIpDb>,
    asn: Option<&vp_rule::AsnDb>,
) -> Option<Arc<vp_core::InboundGate>> {
    let has_geoip = !allow_geoip.is_empty() || !block_geoip.is_empty();
    let has_asn = !allow_asn.is_empty() || !block_asn.is_empty();

    let ip_filter: Option<Arc<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>> = if has_geoip
        || has_asn
    {
        let mut allow_geo_matchers = Vec::new();
        for code in allow_geoip {
            let code_up = code.trim().to_ascii_uppercase();
            if code_up == "LAN" || code_up == "PRIVATE" {
                allow_geo_matchers.push(vp_rule::GeoIpMatcher::LanOrPrivate);
            } else if let Some(db) = geoip {
                if let Some(m) = db.matcher(code.clone()) {
                    allow_geo_matchers.push(m);
                }
            } else {
                warn!("配置了 allow_geoip: {code} 但未加载 GeoIP 数据库，该规则将无法匹配外网 IP");
            }
        }

        let mut block_geo_matchers = Vec::new();
        for code in block_geoip {
            let code_up = code.trim().to_ascii_uppercase();
            if code_up == "LAN" || code_up == "PRIVATE" {
                block_geo_matchers.push(vp_rule::GeoIpMatcher::LanOrPrivate);
            } else if let Some(db) = geoip {
                if let Some(m) = db.matcher(code.clone()) {
                    block_geo_matchers.push(m);
                }
            }
        }

        let allow_asn_matcher = if !allow_asn.is_empty() {
            if let Some(db) = asn {
                let s = allow_asn
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                db.matcher(&s)
            } else {
                warn!("配置了 allow_asn 但未加载 ASN 数据库");
                None
            }
        } else {
            None
        };

        let block_asn_matcher = if !block_asn.is_empty() {
            if let Some(db) = asn {
                let s = block_asn
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                db.matcher(&s)
            } else {
                warn!("配置了 block_asn 但未加载 ASN 数据库");
                None
            }
        } else {
            None
        };

        let has_allow_geo = !allow_geoip.is_empty();
        let has_allow_asn = !allow_asn.is_empty();

        Some(Arc::new(move |ip: std::net::IpAddr| {
            // 1. 显式黑名单 block_geoip 匹配直接拒绝
            for m in &block_geo_matchers {
                if m.matches(ip) {
                    return false;
                }
            }
            // 2. 显式黑名单 block_asn 匹配直接拒绝
            if let Some(ref m) = block_asn_matcher {
                if m.matches(ip) {
                    return false;
                }
            }
            // 3. 白名单 allow_geoip 检查（非空时必须命中任一）
            if has_allow_geo {
                let matched = allow_geo_matchers.iter().any(|m| m.matches(ip));
                if !matched {
                    return false;
                }
            }
            // 4. 白名单 allow_asn 检查（非空时必须命中任一）
            if has_allow_asn {
                let matched = allow_asn_matcher
                    .as_ref()
                    .map(|m| m.matches(ip))
                    .unwrap_or(false);
                if !matched {
                    return false;
                }
            }
            true
        }))
    } else {
        None
    };

    let rrl = rrl_cfg.map(|rc| {
        Arc::new(vp_core::UdpRrlLimiter::new(
            rc.max_qps.unwrap_or(10),
            rc.burst.unwrap_or(20),
            rc.slip.unwrap_or(2),
        ))
    });

    if ip_filter.is_some() || knock.is_some() || rrl.is_some() {
        Some(Arc::new(vp_core::InboundGate::new(ip_filter, knock, rrl)))
    } else {
        None
    }
}

/// 构建 listeners / inbounds 段的服务端入站（tproxy/redir/mixed/socks5/http/trojan/vmess/vless/ss...）
/// 流式监听器统一出口：配置了 cert/key 时套 TLS 前置层
/// （对外终结 TLS，明文回送内层；内层固定 127.0.0.1:0，公网不可达）。
/// 仅给 cert 或仅给 key 视为配置错误（不再静默忽略）。
fn finish_tcp_listener(
    l: &vp_config::ListenerCfg,
    tag: &str,
    gate: Option<Arc<vp_core::InboundGate>>,
    alpn: &[&str],
    build: impl FnOnce(&str, u16) -> Result<Arc<dyn vp_core::Inbound>>,
) -> Result<Arc<dyn vp_core::Inbound>> {
    let tls = match (l.cert.as_deref(), l.key.as_deref()) {
        (Some(c), Some(k)) => Some(vp_transport::tls::server_acceptor(
            &load_pem(c, "cert")?,
            &load_pem(k, "key")?,
            alpn,
        )?),
        (Some(_), None) | (None, Some(_)) => {
            return Err(Error::Config(format!(
                "{tag} listener: cert 与 key 必须成对提供"
            )));
        }
        _ => None,
    };
    match tls {
        // TLS 前置：内层固定回环 + 随机端口，公网不可达
        Some(acc) => {
            let inner = build("127.0.0.1", 0)?;
            Ok(Arc::new(vp_protocol::TlsFrontInbound::new(
                l.listen.clone().unwrap_or_else(|| "0.0.0.0".into()),
                l.port,
                tag,
                acc,
                inner,
                gate,
            )))
        }
        // 无 TLS：内层直连对外端口
        None => build(l.listen.as_deref().unwrap_or("0.0.0.0"), l.port),
    }
}

fn build_listener(
    l: &vp_config::ListenerCfg,
    global_user_mgr: Arc<vp_core::UserManager>,
    gate: Option<Arc<vp_core::InboundGate>>,
) -> Result<Arc<dyn vp_core::Inbound>> {
    let tag = l.name.as_str();
    let bind = l.listen.as_deref().unwrap_or("0.0.0.0");
    match l.kind.as_str() {
        "tproxy" => Ok(Arc::new(vp_protocol::tproxy::TproxyInbound::new(
            bind, l.port, tag,
        ))),
        "redir" => Ok(Arc::new(vp_protocol::redir::RedirInbound::new(
            bind, l.port, tag,
        ))),
        "mixed" => Ok(Arc::new(vp_protocol::inbound::MixedInbound::with_gate(
            bind.to_string(),
            l.port,
            tag,
            gate,
        ))),
        "socks" | "socks5" => Ok(Arc::new(vp_protocol::inbound::Socks5Inbound::with_gate(
            bind.to_string(),
            l.port,
            tag,
            gate,
        ))),
        "http" => Ok(Arc::new(vp_protocol::inbound::HttpInbound::with_gate(
            bind.to_string(),
            l.port,
            tag,
            gate,
        ))),
        "trojan" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let mut users = l.users.clone();
            for u in global_user_mgr.all_users() {
                if !users.iter().any(|s| s == &*u.secret) {
                    users.push(u.secret.to_string());
                }
            }
            if users.is_empty() && l.fallback.is_none() {
                return Err(Error::Config(
                    "trojan listener 需要 users（密码）或 fallback 回落目标".into(),
                ));
            }
            finish_tcp_listener(l, tag, gate.clone(), &[], move |bind, port| {
                Ok(Arc::new(vp_protocol::trojan::TrojanInbound::with_gate(
                    bind,
                    port,
                    tag,
                    &users,
                    l.fallback.clone(),
                    Some(global_user_mgr),
                    gate,
                )?))
            })
        }
        "vmess" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let mut users = l.users.clone();
            for uc in &l.user_configs {
                if !users.iter().any(|s| s == &uc.secret)
                    && vp_crypto::vmess_kdf::parse_uuid(&uc.secret).is_ok()
                {
                    users.push(uc.secret.clone());
                }
            }
            if users.is_empty() {
                return Err(Error::Config(
                    "vmess listener 需要 users（uuid）或 user_configs".into(),
                ));
            }
            finish_tcp_listener(l, tag, gate.clone(), &[], move |bind, port| {
                Ok(Arc::new(vp_protocol::vmess::VmessInbound::with_gate(
                    bind,
                    port,
                    tag,
                    &users,
                    Some(global_user_mgr),
                    gate,
                )?))
            })
        }
        "vless" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let mut users = l.users.clone();
            // 全局用户池可能含其它协议监听器的非 UUID 凭据（ss/trojan 密码等），
            // vless 只能接受合法 UUID，否则整条监听器构建失败
            for u in global_user_mgr.all_users() {
                if !users.iter().any(|s| s == &*u.secret)
                    && vp_crypto::vmess_kdf::parse_uuid(&u.secret).is_ok()
                {
                    users.push(u.secret.to_string());
                }
            }
            if users.is_empty() && l.fallback.is_none() {
                return Err(Error::Config(
                    "vless listener 需要 users（uuid）或 fallback 回落目标".into(),
                ));
            }
            finish_tcp_listener(l, tag, gate.clone(), &[], move |bind, port| {
                Ok(Arc::new(vp_protocol::vless::VlessInbound::with_gate(
                    bind,
                    port,
                    tag,
                    &users,
                    l.fallback.clone(),
                    Some(global_user_mgr),
                    gate,
                )?))
            })
        }
        "anytls" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let mut users = l.users.clone();
            for u in &l.user_configs {
                if !users.iter().any(|s| s == &u.secret) {
                    users.push(u.secret.clone());
                }
            }
            for u in global_user_mgr.all_users() {
                if !users.iter().any(|s| s == &*u.secret) {
                    users.push(u.secret.to_string());
                }
            }
            if users.is_empty() {
                return Err(Error::Config(
                    "anytls listener 需要 users（密码）或 user_configs".into(),
                ));
            }
            finish_tcp_listener(l, tag, gate.clone(), &[], move |bind, port| {
                Ok(Arc::new(vp_protocol::anytls::AnytlsInbound::with_gate(
                    bind,
                    port,
                    tag,
                    &users,
                    None,
                    Some(global_user_mgr),
                    gate,
                )?))
            })
        }
        "mieru" => {
            if l.users.is_empty() {
                return Err(Error::Config(
                    "mieru listener 需要 users（username:password）".into(),
                ));
            }
            finish_tcp_listener(l, tag, gate, &[], |bind, port| {
                Ok(Arc::new(vp_protocol::mieru::MieruInbound::new(
                    bind, port, tag, &l.users,
                )?))
            })
        }
        "brook" => {
            if l.users.is_empty() {
                return Err(Error::Config("brook listener 需要 users（密码）".into()));
            }
            finish_tcp_listener(l, tag, gate, &[], |bind, port| {
                Ok(Arc::new(vp_protocol::brook::BrookInbound::new(
                    bind, port, tag, &l.users,
                )?))
            })
        }
        "snell" => {
            if l.users.is_empty() {
                return Err(Error::Config(
                    "snell listener 需要 users（psk 凭据）".into(),
                ));
            }
            finish_tcp_listener(l, tag, gate, &[], |bind, port| {
                Ok(Arc::new(vp_protocol::snell::SnellInbound::new(
                    bind,
                    port,
                    tag,
                    &l.users,
                    vp_protocol::snell::VERSION_4,
                )?))
            })
        }
        "naive" => {
            if l.users.is_empty() {
                return Err(Error::Config(
                    "naive listener 需要 users（username:password）".into(),
                ));
            }
            if l.cert.is_none() || l.key.is_none() {
                return Err(Error::Config(
                    "naive listener 需要 cert/key（naive 协议本身即 HTTPS/H2）".into(),
                ));
            }
            finish_tcp_listener(l, tag, gate, &["h2"], |bind, port| {
                Ok(Arc::new(vp_protocol::naive::NaiveInbound::new(
                    bind, port, tag, &l.users,
                )?))
            })
        }
        "ss" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let password = l.users.first().cloned().unwrap_or_else(|| {
                l.user_configs
                    .first()
                    .map(|u| u.secret.clone())
                    .unwrap_or_default()
            });
            let cipher = l.cipher.as_deref().unwrap_or("aes-128-gcm");
            let stls = match &l.shadow_tls {
                Some(o) => {
                    let host = o.host.clone().ok_or_else(|| {
                        Error::Config("shadow-tls 入站缺少 host（伪装站）".into())
                    })?;
                    let pw = o
                        .password
                        .clone()
                        .ok_or_else(|| Error::Config("shadow-tls 入站缺少 password".into()))?;
                    Some(vp_protocol::shadowtls::ShadowTlsDial {
                        host,
                        port: o.port.unwrap_or(443),
                        password: pw,
                    })
                }
                None => None,
            };
            Ok(Arc::new(vp_protocol::ss::SsInbound::with_gate(
                bind,
                l.port,
                tag,
                cipher,
                &password,
                stls,
                Some(global_user_mgr),
                gate,
            )?))
        }
        "tuic" | "tuic5" | "tuic-v5" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &[]);
            let cert_val = l.cert.as_deref().ok_or_else(|| {
                Error::Config("tuic listener 需要 cert 证书配置 (文件路径或 PEM)".into())
            })?;
            let key_val = l.key.as_deref().ok_or_else(|| {
                Error::Config("tuic listener 需要 key 私钥配置 (文件路径或 PEM)".into())
            })?;
            let cert_pem = load_pem(cert_val, "tuic cert")?;
            let key_pem = load_pem(key_val, "tuic key")?;
            if l.users.is_empty() && l.user_configs.is_empty() {
                return Err(Error::Config(
                    "tuic listener 需要 users（'uuid:password' 格式）或 user_configs".into(),
                ));
            }
            let mut users = Vec::new();
            for u in &l.users {
                if let Some((uuid, pw)) = u.split_once(':') {
                    users.push((uuid.trim().to_string(), pw.trim().to_string()));
                } else {
                    return Err(Error::Config(format!(
                        "tuic user 格式非法 (期望 'uuid:password'，收到: {u})"
                    )));
                }
            }
            for uc in &l.user_configs {
                if let Some((uuid, pw)) = uc.secret.split_once(':') {
                    users.push((uuid.trim().to_string(), pw.trim().to_string()));
                } else if let Some(ref name) = uc.name {
                    users.push((name.trim().to_string(), uc.secret.trim().to_string()));
                }
            }
            Ok(Arc::new(vp_protocol::tuic::TuicInbound::with_gate(
                bind,
                l.port,
                tag,
                users,
                cert_pem,
                key_pem,
                Some(global_user_mgr),
                gate,
            )))
        }
        "hy" | "hysteria" | "hysteria1" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let cert_val = l.cert.as_deref().ok_or_else(|| {
                Error::Config("hysteria listener 需要 cert 证书配置 (文件路径或 PEM)".into())
            })?;
            let key_val = l.key.as_deref().ok_or_else(|| {
                Error::Config("hysteria listener 需要 key 私钥配置 (文件路径或 PEM)".into())
            })?;
            let cert_pem = load_pem(cert_val, "hysteria cert")?;
            let key_pem = load_pem(key_val, "hysteria key")?;
            let mut users = l.users.clone();
            for u in global_user_mgr.all_users() {
                if !users.iter().any(|s| s == &*u.secret) {
                    users.push(u.secret.to_string());
                }
            }
            let obfs_pw = l
                .obfs_password
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    l.obfs
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("xplus"))
                });
            Ok(Arc::new(
                vp_protocol::hysteria::Hysteria1Inbound::with_gate(
                    bind,
                    l.port,
                    tag,
                    &users,
                    cert_pem,
                    key_pem,
                    Some(global_user_mgr),
                    obfs_pw,
                    l.protocol.as_deref(),
                    l.alpn.clone(),
                    gate,
                )?,
            ))
        }
        "hy2" | "hysteria2" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let cert_val = l.cert.as_deref().ok_or_else(|| {
                Error::Config("hysteria2 listener 需要 cert 证书配置 (文件路径或 PEM)".into())
            })?;
            let key_val = l.key.as_deref().ok_or_else(|| {
                Error::Config("hysteria2 listener 需要 key 私钥配置 (文件路径或 PEM)".into())
            })?;
            let cert_pem = load_pem(cert_val, "hysteria2 cert")?;
            let key_pem = load_pem(key_val, "hysteria2 key")?;
            let mut users = l.users.clone();
            for u in global_user_mgr.all_users() {
                if !users.iter().any(|s| s == &*u.secret) {
                    users.push(u.secret.to_string());
                }
            }
            if users.is_empty() {
                return Err(Error::Config(
                    "hysteria2 listener 需要 users（密码列表）或 user_configs".into(),
                ));
            }
            let salamander_pw = if l.obfs.as_deref() == Some("salamander") {
                l.obfs_password
                    .as_deref()
                    .or_else(|| users.first().map(|s| s.as_str()))
            } else {
                l.obfs_password.as_deref()
            };
            let ports = l.ports.as_deref().and_then(|spec| {
                let list = parse_ports_list(spec);
                if list.len() > 64 {
                    #[cfg(target_os = "linux")]
                    {
                        debug!(
                            "listener [{}] ports 包含 {} 个端口，将由内核级 iptables REDIRECT 接管，避免用户态海量 socket 绑定",
                            l.name,
                            list.len()
                        );
                        None
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        warn!(
                            "listener [{}] ports 包含 {} 个端口，非 Linux 环境用户态最多绑定前 64 个端口以防文件描述符耗尽",
                            l.name,
                            list.len()
                        );
                        Some(list[..64].to_vec())
                    }
                } else if list.is_empty() {
                    None
                } else {
                    Some(list)
                }
            });
            Ok(Arc::new(
                vp_protocol::hysteria2::Hysteria2Inbound::with_gate(
                    bind,
                    l.port,
                    tag,
                    &users,
                    cert_pem,
                    key_pem,
                    Some(global_user_mgr),
                    salamander_pw,
                    ports,
                    gate,
                ),
            ))
        }
        "mux" | "multiplex" | "tls-mux" => {
            populate_user_manager(&global_user_mgr, &l.user_configs, &l.users);
            let mut users = l.users.clone();
            for u in global_user_mgr.all_users() {
                if !users.iter().any(|s| s == &*u.secret) {
                    users.push(u.secret.to_string());
                }
            }
            let cert_pem = match l.cert.as_deref() {
                Some(c) => Some(load_pem(c, "tls-mux cert")?),
                None => None,
            };
            let key_pem = match l.key.as_deref() {
                Some(k) => Some(load_pem(k, "tls-mux key")?),
                None => None,
            };
            let reality = if let Some(ref r) = l.reality {
                let pri_key =
                    vp_transport::reality_server::parse_reality_private_key(&r.private_key)?;
                let mut sids = Vec::new();
                for sid_str in &r.short_ids {
                    sids.push(vp_transport::reality_server::parse_short_id(sid_str)?);
                }
                Some(Arc::new(
                    vp_transport::reality_server::RealityServerConfig::new(
                        pri_key,
                        sids,
                        r.dest.clone(),
                        r.server_names.clone(),
                    ),
                ))
            } else {
                None
            };

            let options = vp_protocol::inbound::TlsMuxOptions {
                cert_pem,
                key_pem,
                reality,
                sni_routes: l.sni_routes.clone(),
                fallback: l.fallback.clone(),
                users,
                user_mgr: Some(global_user_mgr),
                gate,
            };
            Ok(Arc::new(vp_protocol::inbound::TlsMuxInbound::new(
                bind, l.port, tag, options,
            )?))
        }
        other => Err(Error::Unsupported(format!(
            "listener 类型 {other:?}（支持 tproxy/redir/mixed/socks5/http/trojan/vmess/vless/ss/tuic/hysteria/hysteria2/mux 等）"
        ))),
    }
}

fn load_pem(val: &str, what: &str) -> Result<Vec<u8>> {
    let trimmed = val.trim_start();
    if trimmed.starts_with("-----BEGIN") {
        Ok(val.as_bytes().to_vec())
    } else {
        std::fs::read(val).map_err(|e| Error::Config(format!("读取 {what} 失败 ({val}): {e}")))
    }
}

pub(crate) fn fetch_remote_provider(url: &str, ua: &str) -> std::result::Result<String, String> {
    let resp = ureq::get(url)
        .timeout(std::time::Duration::from_secs(15))
        .set("User-Agent", ua)
        .call()
        .map_err(|e| format!("{e}"))?;
    let mut body = String::new();
    use std::io::Read;
    resp.into_reader()
        .take(16 << 20)
        .read_to_string(&mut body)
        .map_err(|e| format!("{e}"))?;
    Ok(body)
}

async fn load_proxy_providers(
    cfg: &vp_config::Config,
    base_dir: &Path,
) -> Result<(
    HashMap<String, Vec<vp_config::ProxyCfg>>,
    HashMap<String, String>,
)> {
    let mut out_proxies = HashMap::new();
    let mut out_texts = HashMap::new();

    for (name, p) in &cfg.proxy_providers {
        let cache_path = p
            .path
            .as_ref()
            .map(|p| base_dir.join(p))
            .unwrap_or_else(|| base_dir.join(".cache").join(format!("{name}.yaml")));

        let text = if let Some(ref url) = p.url {
            let u = url.clone();
            let filter = p.filter.clone();
            let res = tokio::task::spawn_blocking(move || {
                fetch_remote_provider(&u, "vpcore/proxy-provider")
            })
            .await
            .map_err(|e| Error::Config(format!("proxy-provider 拉取任务失败: {e}")))?;
            match res {
                Ok(t)
                    if vp_protocol::sub::parse_provider_proxies(&t, filter.as_deref()).is_ok() =>
                {
                    if let Some(parent) = cache_path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(&cache_path, &t);
                    info!("proxy-provider {name:?} 在线拉取成功并已写入缓存");
                    t
                }
                other => {
                    let err_msg = match other {
                        Ok(_) => "在线拉取内容格式校验未通过".to_string(),
                        Err(e) => e,
                    };
                    if cache_path.exists() {
                        warn!(
                            "proxy-provider {name:?} 在线拉取失败 ({err_msg})，降级使用本地缓存: {}",
                            cache_path.display()
                        );
                        std::fs::read_to_string(&cache_path).map_err(|e| {
                            Error::Config(format!("proxy-provider {name:?} 缓存读取失败: {e}"))
                        })?
                    } else {
                        return Err(Error::Config(format!(
                            "proxy-provider {name:?} 在线拉取失败且无可用本地缓存: {err_msg}"
                        )));
                    }
                }
            }
        } else {
            std::fs::read_to_string(&cache_path)
                .map_err(|e| Error::Config(format!("proxy-provider {name:?} 读取失败: {e}")))?
        };

        let proxies = vp_protocol::sub::parse_provider_proxies(&text, p.filter.as_deref())
            .map_err(|e| Error::Config(format!("proxy-provider {name:?} 解析失败: {e}")))?;

        out_texts.insert(name.clone(), text);
        out_proxies.insert(name.clone(), proxies);
    }

    Ok((out_proxies, out_texts))
}

use std::sync::atomic::{AtomicI64 as RuleCounter, Ordering::Relaxed};
static RULE_LOAD_MS: RuleCounter = RuleCounter::new(-2);
static RULE_CACHE_HITS: RuleCounter = RuleCounter::new(0);
static RULE_FETCHES: RuleCounter = RuleCounter::new(0);
static MIRROR_SOURCES: RuleCounter = RuleCounter::new(0);
static RULE_COMPILE_MS: RuleCounter = RuleCounter::new(-2);
static CACHE_READ_US: RuleCounter = RuleCounter::new(0);
static CACHE_PARSE_US: RuleCounter = RuleCounter::new(0);
static REMOTE_RULES: RuleCounter = RuleCounter::new(-2);
static REMOTE_GEO: RuleCounter = RuleCounter::new(-2);

pub fn rule_startup_metric(index: i32) -> i64 {
    match index {
        0 => RULE_LOAD_MS.load(Relaxed),
        1 => RULE_CACHE_HITS.load(Relaxed),
        2 => RULE_FETCHES.load(Relaxed),
        3 => MIRROR_SOURCES.load(Relaxed),
        4 => RULE_COMPILE_MS.load(Relaxed),
        5 => CACHE_READ_US.load(Relaxed) / 1000,
        6 => CACHE_PARSE_US.load(Relaxed) / 1000,
        7 => REMOTE_RULES.load(Relaxed),
        8 => REMOTE_GEO.load(Relaxed),
        _ => -2,
    }
}

fn rule_refresh_seconds(configured: Option<u64>, managed: bool) -> u64 {
    configured.unwrap_or(if managed { 24 * 60 * 60 } else { 0 })
}

// Only translate named public repositories. Never send arbitrary subscription
// URLs, user info, query parameters, or encoded paths to a third party.
fn public_rule_cdn(url: &str) -> Option<String> {
    let raw = url.strip_prefix("https://raw.githubusercontent.com/")?;
    let mut parts = raw.splitn(3, '/');
    let (owner, repo, rest) = (parts.next()?, parts.next()?, parts.next()?);
    let (branch, path) = rest
        .strip_prefix("refs/heads/")
        .unwrap_or(rest)
        .split_once('/')?;
    let supported = match (owner, repo, branch) {
        ("SagerNet", "sing-geoip" | "sing-geosite", "rule-set") => path.ends_with(".srs"),
        ("Loyalsoldier", "clash-rules", "release") => path.ends_with(".txt"),
        ("MetaCubeX", "meta-rules-dat", "meta") => {
            path.starts_with("geo/")
                && [".mrs", ".srs", ".yaml", ".list"]
                    .iter()
                    .any(|ext| path.ends_with(*ext))
        }
        _ => false,
    };
    if !supported
        || !path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return None;
    }
    Some(format!(
        "https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{path}"
    ))
}

type ParsedSource = (vp_rule::provider::RuleSet, Vec<u8>);

fn fetch_rule_source(
    url: &str,
    ua: &str,
    behavior: vp_rule::provider::Behavior,
    previous: Option<&ProviderEntry>,
) -> std::result::Result<ParsedSource, String> {
    let parse = |bytes: Vec<u8>| {
        if !bytes
            .iter()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| *b != b'<')
        {
            return Err("empty or HTML rule source".to_owned());
        }
        if let Some(old) = previous.filter(|entry| entry.bytes.as_slice() == bytes.as_slice()) {
            return Ok((old.set.clone(), bytes));
        }
        let set = vp_rule::provider::RuleSet::parse(&bytes, behavior, None)?;
        Ok((set, bytes))
    };
    if let Some(cdn) = public_rule_cdn(url)
        && let Ok(source) = fetch_binary_with_timeout(&cdn, ua, 5).and_then(parse)
    {
        return Ok(source);
    }
    fetch_remote_binary(url, ua).and_then(parse)
}

#[test]
fn public_mirror_and_cache_policy() {
    assert_eq!(rule_refresh_seconds(None, true), 86400);
    assert_eq!(rule_refresh_seconds(Some(3600), true), 3600);
    assert_eq!(rule_refresh_seconds(Some(0), true), 0);
    assert_eq!(rule_refresh_seconds(None, false), 0);
    let raw = "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/direct.txt";
    assert_eq!(
        public_rule_cdn(raw).as_deref(),
        Some("https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt")
    );
    assert!(public_rule_cdn(&format!("{raw}?token=secret")).is_none());
    assert!(public_rule_cdn(&raw.replace("direct.txt", "../secret.txt")).is_none());
    assert!(public_rule_cdn(&raw.replace("Loyalsoldier", "private")).is_none());
    assert!(public_rule_cdn(&raw.replace("githubusercontent.com", "example.com")).is_none());
}

fn is_source_cache(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("source-"))
        .and_then(|n| n.strip_suffix(".rules"))
        .is_some_and(|key| key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// 读缓存并一次性解析成可共享的规则集：解析只做这一遍，
/// 后续校验、编译、热更新都复用同一个 `Arc<ProviderPayload>`。
/// 返回 `(已解析规则集, 原始字节)`，字节仅用于内容比对与落盘。
fn read_rule_cache(
    path: &Path,
    behavior: vp_rule::provider::Behavior,
) -> Option<(vp_rule::provider::RuleSet, Vec<u8>)> {
    if !is_source_cache(path) {
        return None;
    }
    let start = std::time::Instant::now();
    let bytes = std::fs::read(path).ok()?;
    CACHE_READ_US.fetch_add(start.elapsed().as_micros() as i64, Relaxed);
    if bytes.is_empty() {
        return None;
    }
    let start = std::time::Instant::now();
    // 缓存内容按严格口径校验：损坏/截断的缓存视为未命中，重新拉取而不是静默丢行
    let parsed = vp_rule::provider::RuleSet::parse(&bytes, behavior, None);
    CACHE_PARSE_US.fetch_add(start.elapsed().as_micros() as i64, Relaxed);
    parsed.ok().map(|set| (set, bytes))
}

#[test]
fn startup_cache_requires_a_source_key_and_valid_rules() {
    let dir = std::env::temp_dir().join(format!("vp-rules-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("source-{}.rules", "a".repeat(64)));
    let behavior = vp_rule::provider::Behavior::Domain;
    let rules = b"payload:\n  - 'example.com'\n";
    std::fs::write(&path, rules).unwrap();
    let (set, bytes) = read_rule_cache(&path, behavior).unwrap();
    assert_eq!(bytes.as_slice(), rules);
    match &*set.payload {
        vp_rule::provider::ProviderPayload::Domain(d) => assert!(d.matches("example.com")),
        _ => panic!("应为 domain 规则集"),
    }
    std::fs::write(&path, b"").unwrap();
    assert!(read_rule_cache(&path, behavior).is_none());
    assert!(!is_source_cache(&dir.join("old.rules")));
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn cache_with_broken_classical_ip_line_is_not_reused() {
    let dir = std::env::temp_dir().join(format!("vp-rules-broken-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("source-{}.rules", "b".repeat(64)));
    // 截断的 IP-CIDR 行：严格口径下整份缓存应视为无效（走重新拉取），不能静默丢行后复用
    std::fs::write(&path, b"IP-CIDR,1.2.3.4/33\nDOMAIN-SUFFIX,example.com\n").unwrap();
    assert!(
        read_rule_cache(&path, vp_rule::provider::Behavior::Classical).is_none(),
        "损坏的 classical 缓存不能被当作命中"
    );
    std::fs::write(&path, b"IP-CIDR,10.0.0.0/8\nDOMAIN-SUFFIX,example.com\n").unwrap();
    assert!(read_rule_cache(&path, vp_rule::provider::Behavior::Classical).is_some());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

/// 已加载的规则集条目：解析结果（`Arc` 共享）、原始字节、缓存位置与刷新计划。
#[derive(Clone)]
struct ProviderEntry {
    set: vp_rule::provider::RuleSet,
    bytes: Arc<Vec<u8>>,
    cache_path: PathBuf,
    /// 远程 provider 的刷新间隔（秒）；0 = 不刷新
    interval: u64,
    /// 启动时按缓存文件年龄算出的"已过秒数"，用于错峰首次刷新
    age_secs: u64,
}

type ProviderState = Arc<RwLock<HashMap<String, ProviderEntry>>>;

/// name → 已解析规则集（编译期只共享 Arc，不重新解析）
fn provider_map(entries: &HashMap<String, ProviderEntry>) -> vp_rule::provider::ProviderMap {
    entries
        .iter()
        .map(|(name, entry)| (name.clone(), entry.set.clone()))
        .collect()
}

/// 后台刷新事件：某个 provider 抓到新内容（已解析好）。
struct ProviderRefreshEvent {
    name: String,
    fetched: std::result::Result<(vp_rule::provider::RuleSet, Vec<u8>), String>,
}

// A fixed deadline and event count also bound a stream of repeated names.
// A single large provider is still accepted, but ends the batch immediately.
async fn collect_refreshes(
    first: ProviderRefreshEvent,
    rx: &mut tokio::sync::mpsc::Receiver<ProviderRefreshEvent>,
) -> Vec<ProviderRefreshEvent> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(200);
    let mut batch = HashMap::new();
    let mut bytes = 0usize;
    let mut event = first;
    for index in 0..16 {
        bytes += event.fetched.as_ref().map_or(0, |(_, b)| b.len());
        if event.fetched.is_ok() || !batch.contains_key(&event.name) {
            batch.insert(event.name.clone(), event);
        }
        if index == 15
            || bytes >= 16 << 20
            || batch.len() >= 8
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        let Ok(Some(next)) = tokio::time::timeout_at(deadline, rx.recv()).await else {
            break;
        };
        event = next;
    }
    batch.into_values().collect()
}

fn spawn_provider_fetchers(
    sources: &HashMap<String, vp_config::RuleProviderCfg>,
    loaded: &ProviderState,
    tx: tokio::sync::mpsc::Sender<ProviderRefreshEvent>,
) {
    for (name, p) in sources {
        let Some(ref url) = p.url else { continue };
        let Some(entry) = loaded.read().unwrap().get(name).cloned() else {
            continue;
        };
        if entry.interval == 0 {
            continue;
        }
        let behavior = entry.set.behavior;
        let name = name.clone();
        let url = url.clone();
        let interval = entry.interval;
        let age = entry.age_secs;
        let loaded = loaded.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            // 沿用配置的刷新周期，跨重连保留剩余时间（错峰启动）
            let delay = std::time::Duration::from_secs(interval.saturating_sub(age).max(1));
            let mut ticker = tokio::time::interval_at(
                tokio::time::Instant::now() + delay,
                std::time::Duration::from_secs(interval.max(1)),
            );
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tx.closed() => break,
                    _ = ticker.tick() => {}
                }
                let Ok(slot) = tx.reserve().await else { break };
                let u = url.clone();
                let previous = loaded.read().unwrap().get(&name).cloned();
                let res = tokio::task::spawn_blocking(move || {
                    fetch_rule_source(
                        &u,
                        crate::consts::USER_AGENT_RULE_PROVIDER,
                        behavior,
                        previous.as_ref(),
                    )
                })
                .await;
                let fetched = res.unwrap_or_else(|e| Err(format!("任务异常: {e}")));
                slot.send(ProviderRefreshEvent {
                    name: name.clone(),
                    fetched,
                });
            }
        });
    }
}

/// 用给定的规则集表编译一次全量路由（后台线程执行；编译失败返回 None 并告警）。
#[allow(clippy::too_many_arguments)]
async fn compile_with_providers(
    rules_spec: &[String],
    sub_rules: &HashMap<String, Vec<String>>,
    known: &std::collections::HashSet<String>,
    geosite: &Option<GeoSiteDb>,
    geoip: &Option<vp_rule::GeoIpDb>,
    asn: &Option<vp_rule::AsnDb>,
    providers: vp_rule::provider::ProviderMap,
) -> Option<vp_rule::RuleEngine> {
    let rules_spec = rules_spec.to_vec();
    let sub_rules = sub_rules.clone();
    let known = known.clone();
    let geosite = geosite.clone();
    let geoip = geoip.clone();
    let asn = asn.clone();
    let compiled = tokio::task::spawn_blocking(move || {
        let is_known = |t: &str| known.contains(t) || vp_config::is_builtin(t);
        let env = CompileEnv {
            is_known_target: &is_known,
            geosite: &geosite,
            geoip: &geoip,
            asn: &asn,
            providers: &providers,
            sub_rules: &sub_rules,
        };
        vp_rule::compile(&rules_spec, &env)
    })
    .await;
    match compiled {
        Ok(Ok(rules)) => Some(rules),
        Ok(Err(errs)) => {
            warn!("规则重编译失败，整批沿用旧规则: {errs:?}");
            None
        }
        Err(e) => {
            warn!("规则重编译任务异常，整批沿用旧规则: {e}");
            None
        }
    }
}

/// 合并窗口内的一批刷新结果：全部校验与编译成功后才一次替换路由。
#[allow(clippy::too_many_arguments)]
async fn apply_provider_batch(
    batch: Vec<ProviderRefreshEvent>,
    providers_state: &ProviderState,
    router_handle: &Arc<RouterHandle>,
    rules_spec: &[String],
    sub_rules: &HashMap<String, Vec<String>>,
    known: &std::collections::HashSet<String>,
    geosite: &Option<GeoSiteDb>,
    geoip: &Option<vp_rule::GeoIpDb>,
    asn: &Option<vp_rule::AsnDb>,
) {
    // 1. 收集真正变化的条目；相同内容只刷新缓存文件时间（保留 TTL 语义）
    let mut changed: Vec<(String, vp_rule::provider::RuleSet, Vec<u8>, PathBuf)> = Vec::new();
    for ev in batch {
        let fetched = match ev.fetched {
            Ok(v) => v,
            Err(e) => {
                warn!("rule-provider {} 定时拉取失败，沿用旧规则: {e}", ev.name);
                continue;
            }
        };
        let (set, bytes) = fetched;
        let (is_same, cache_path) = {
            let guard = providers_state.read().unwrap();
            match guard.get(&ev.name) {
                Some(old) => (
                    old.bytes.as_slice() == bytes.as_slice(),
                    old.cache_path.clone(),
                ),
                None => continue,
            }
        };
        if is_same {
            if let Ok(file) = std::fs::File::options().write(true).open(&cache_path) {
                let _ = file.set_modified(std::time::SystemTime::now());
            }
            continue;
        }
        changed.push((ev.name, set, bytes, cache_path));
    }
    if changed.is_empty() {
        return;
    }

    // 2. 候选新状态：只替换变化的那几份，其余共享旧 Arc
    let candidate_map: vp_rule::provider::ProviderMap = {
        let guard = providers_state.read().unwrap();
        let mut map = provider_map(&guard);
        for (name, set, _, _) in &changed {
            map.insert(name.clone(), set.clone());
        }
        map
    };

    // 3. 后台线程编译一次全量路由（只解析变化项，已解析对象共享）
    let Some(new_rules) = compile_with_providers(
        rules_spec,
        sub_rules,
        known,
        geosite,
        geoip,
        asn,
        candidate_map,
    )
    .await
    else {
        return;
    };

    // 4. 缓存先落盘；写成功的条目才更新内存成功状态
    let total = changed.len();
    let mut committed: Vec<String> = Vec::new();
    for (name, set, bytes, cache_path) in changed {
        if let Some(parent) = cache_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let pending = cache_path.with_extension("rules.pending");
        let written = tokio::fs::write(&pending, &bytes).await.is_ok()
            && tokio::fs::rename(&pending, &cache_path).await.is_ok();
        if !written {
            warn!("rule-provider {name} 缓存写入失败，保留旧规则");
            continue;
        }
        let mut guard = providers_state.write().unwrap();
        if let Some(entry) = guard.get_mut(&name) {
            entry.set = set;
            entry.bytes = Arc::new(bytes);
        }
        committed.push(name);
    }
    if committed.is_empty() {
        return;
    }

    // 5. 一次替换路由（平滑）：只有真正落盘生效的条目才进路由
    let rules = if committed.len() == total {
        new_rules
    } else {
        // 有缓存写失败的条目：按 providers_state 里实际提交的规则集重建再编译一次，
        // 避免写盘失败的新规则先进了路由（磁盘/内存不一致）
        warn!("部分 rule-provider 缓存写入失败，按已落盘条目重新编译");
        let remaining = provider_map(&providers_state.read().unwrap());
        let Some(rules) =
            compile_with_providers(rules_spec, sub_rules, known, geosite, geoip, asn, remaining)
                .await
        else {
            return;
        };
        rules
    };
    let cur_router = router_handle.current();
    router_handle.swap(cur_router.clone_with_rules(rules));
    info!(
        "rule-provider 批量刷新完成（{} 项）：规则引擎已平滑替换",
        committed.len()
    );
}

async fn load_providers(
    cfg: &vp_config::Config,
    base_dir: &Path,
) -> Result<HashMap<String, ProviderEntry>> {
    let mut out = HashMap::new();
    let started = std::time::Instant::now();
    let mut loads = cfg.rule_providers.iter().map(|(name, p)| async move {
        let behavior = p
            .behavior
            .as_deref()
            .ok_or_else(|| Error::Config(format!("rule-provider {name:?} 缺少 behavior")))?;
        let behavior = vp_rule::provider::Behavior::parse(behavior)
            .map_err(|e| Error::Config(format!("rule-provider {name:?}: {e}")))?;

        // 缓存路径：优先配置的 path，否则使用 .cache/{name}.txt
        let cache_path = p
            .path
            .as_ref()
            .map(|p| base_dir.join(p))
            .unwrap_or_else(|| base_dir.join(".cache").join(format!("{name}.txt")));
        let cached_source = p
            .path
            .as_ref()
            .is_some_and(|path| is_source_cache(Path::new(path)));
        let interval = rule_refresh_seconds(p.interval, cached_source);
        let age_secs = if cached_source {
            std::fs::metadata(&cache_path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|m| m.elapsed().ok())
                .map(|age| age.as_secs())
                .unwrap_or(0)
        } else {
            0
        };

        let entry_for = |set, bytes: Vec<u8>| ProviderEntry {
            set,
            bytes: Arc::new(bytes),
            cache_path: cache_path.clone(),
            interval,
            age_secs,
        };

        // 1. 读缓存并一次性解析：命中即直接复用解析结果，不再走第二遍解析
        if p.url.is_some() {
            let path = cache_path.clone();
            let cached = tokio::task::spawn_blocking(move || read_rule_cache(&path, behavior))
                .await
                .map_err(|err| Error::Config(format!("rule cache task: {err}")))?;
            if let Some((set, raw)) = cached {
                RULE_CACHE_HITS.fetch_add(1, Relaxed);
                return Ok((name.clone(), entry_for(set, raw)));
            }
        }

        let (set, raw) = if let Some(ref url) = p.url {
            if public_rule_cdn(url).is_some() {
                MIRROR_SOURCES.fetch_add(1, Relaxed);
            }
            RULE_FETCHES.fetch_add(1, Relaxed);
            let u = url.clone();
            let res = tokio::task::spawn_blocking(move || {
                fetch_rule_source(&u, "vpcore/rule-provider", behavior, None)
            })
            .await
            .map_err(|e| Error::Config(format!("拉取任务失败: {e}")))?;
            match res {
                Ok((set, t)) => {
                    if let Some(parent) = cache_path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let pending = cache_path.with_extension("rules.pending");
                    if std::fs::write(&pending, &t).is_err()
                        || std::fs::rename(&pending, &cache_path).is_err()
                    {
                        warn!("rule-provider {name:?} cache write failed");
                    }
                    (set, t)
                }
                Err(e) => {
                    // A keyed cache reaching this branch already failed validation.
                    if !is_source_cache(&cache_path) && cache_path.exists() {
                        warn!(
                            "rule-provider {name:?} 在线拉取失败 ({e})，降级使用本地缓存: {}",
                            cache_path.display()
                        );
                        let raw = std::fs::read(&cache_path).map_err(|err| {
                            Error::Config(format!("rule-provider {name:?} 缓存读取失败: {err}"))
                        })?;
                        let set = vp_rule::provider::RuleSet::parse(&raw, behavior, None).map_err(
                            |err| {
                                Error::Config(format!("rule-provider {name:?} 缓存解析失败: {err}"))
                            },
                        )?;
                        (set, raw)
                    } else {
                        return Err(Error::Config(format!(
                            "rule-provider {name:?} 在线拉取失败且无可用本地缓存: {e}"
                        )));
                    }
                }
            }
        } else {
            // 本地文件读取：解析一次，之后编译 / 刷新都共享这个不可变对象
            let path = cache_path.clone();
            tokio::task::spawn_blocking(move || {
                let raw = std::fs::read(path).map_err(|err| err.to_string())?;
                let set = vp_rule::provider::RuleSet::parse_lenient(&raw, behavior)?;
                Ok::<_, String>((set, raw))
            })
            .await
            .map_err(|err| Error::Config(format!("rule file task: {err}")))?
            .map_err(|err| Error::Config(format!("rule-provider {name:?}: {err}")))?
        };

        Ok::<_, Error>((name.clone(), entry_for(set, raw)))
    });
    // Bound memory and network concurrency. Never race writers to the same path.
    let mut paths = std::collections::HashSet::new();
    let independent = cfg.rule_providers.iter().all(|(name, p)| {
        paths.insert(
            p.path
                .as_ref()
                .map(|path| base_dir.join(path))
                .unwrap_or_else(|| base_dir.join(".cache").join(format!("{name}.txt"))),
        )
    });
    while let Some(first) = loads.next() {
        if independent {
            if let Some(second) = loads.next() {
                if let Some(third) = loads.next() {
                    let (a, b, c) = tokio::join!(first, second, third);
                    out.extend([a?, b?, c?]);
                    continue;
                }
                let (a, b) = tokio::join!(first, second);
                out.extend([a?, b?]);
                continue;
            }
        }
        let (name, value) = first.await?;
        out.insert(name, value);
    }
    info!(
        "rule-provider count={} elapsed={:?}",
        out.len(),
        started.elapsed()
    );
    Ok(out)
}

fn fetch_remote_binary(url: &str, ua: &str) -> std::result::Result<Vec<u8>, String> {
    fetch_binary_with_timeout(url, ua, 30)
}

fn fetch_binary_with_timeout(
    url: &str,
    ua: &str,
    seconds: u64,
) -> std::result::Result<Vec<u8>, String> {
    let resp = ureq::get(url)
        .timeout(std::time::Duration::from_secs(seconds))
        .set("User-Agent", ua)
        .call()
        .map_err(|e| format!("{e}"))?;
    let mut bytes = Vec::new();
    use std::io::Read;
    resp.into_reader()
        .take((128 << 20) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{e}"))?;
    if bytes.len() > 128 << 20 {
        return Err("remote binary too large".into());
    }
    Ok(bytes)
}

fn candidate_dirs(base_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    dirs.push(base_dir.to_path_buf());
    if let Ok(cwd) = std::env::current_dir() {
        if !dirs.contains(&cwd) {
            dirs.push(cwd);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let pb = parent.to_path_buf();
            if !dirs.contains(&pb) {
                dirs.push(pb);
            }
        }
    }
    dirs
}

async fn load_geosite(base_dir: &Path, url: Option<&str>) -> Option<GeoSiteDb> {
    let dirs = candidate_dirs(base_dir);
    for d in &dirs {
        for name in ["geosite.dat", "GeoSite.dat"] {
            let p = d.join(name);
            if p.exists() {
                if let Ok(db) = GeoSiteDb::load_file(&p) {
                    info!("geosite 已加载(mmap零拷贝): {}", p.display());
                    return Some(db);
                } else if let Ok(bytes) = std::fs::read(&p) {
                    if let Ok(db) = GeoSiteDb::load(&bytes) {
                        info!("geosite 已加载: {}", p.display());
                        return Some(db);
                    }
                }
            }
        }
    }
    if let Some(u) = url {
        let u = u.to_string();
        let target = base_dir.join("geosite.dat");
        info!("正在从远程拉取 geosite: {u}");
        let res =
            tokio::task::spawn_blocking(move || fetch_remote_binary(&u, "vpcore/geosite")).await;
        if let Ok(Ok(bytes)) = res {
            if let Ok(db) = GeoSiteDb::load(&bytes) {
                let _ = std::fs::write(&target, &bytes);
                info!("geosite 远程拉取成功并已写入: {}", target.display());
                return Some(db);
            }
        }
    }
    info!("未找到 geosite 数据库文件 (geosite.dat)，相关 GEOSITE 规则将优雅跳过");
    None
}

async fn load_geoip(base_dir: &Path, url: Option<&str>) -> Option<vp_rule::geoip::GeoIpDb> {
    let dirs = candidate_dirs(base_dir);
    for d in &dirs {
        for name in [
            "geoip.metadb",
            "Country.mmdb",
            "geoip.dat",
            "GeoIP.dat",
            "geoip.mmdb",
        ] {
            let p = d.join(name);
            if p.exists() {
                if let Ok(db) = vp_rule::geoip::GeoIpDb::load(&p) {
                    info!("geoip 已加载: {}", p.display());
                    return Some(db);
                }
            }
        }
    }
    if let Some(u) = url {
        let u = u.to_string();
        let target = base_dir.join("geoip.metadb");
        info!("正在从远程拉取 geoip: {u}");
        let res =
            tokio::task::spawn_blocking(move || fetch_remote_binary(&u, "vpcore/geoip")).await;
        if let Ok(Ok(bytes)) = res {
            let _ = std::fs::write(&target, &bytes);
            if let Ok(db) = vp_rule::geoip::GeoIpDb::load(&target) {
                info!("geoip 远程拉取成功并已写入: {}", target.display());
                return Some(db);
            }
        }
    }
    info!("未找到 geoip 数据库文件 (geoip.metadb / Country.mmdb)，相关 GEOIP 规则将优雅跳过");
    None
}

/// 加载 ASN 数据库（GeoLite2-ASN.mmdb，用于 IP-ASN / SRC-IP-ASN 规则）
async fn load_asn(base_dir: &Path, url: Option<&str>) -> Option<vp_rule::asn::AsnDb> {
    let dirs = candidate_dirs(base_dir);
    for d in &dirs {
        for name in ["ASN.mmdb", "GeoLite2-ASN.mmdb", "asn.mmdb"] {
            let p = d.join(name);
            if p.exists() {
                if let Ok(db) = vp_rule::asn::AsnDb::load(&p) {
                    info!("asn 已加载: {}", p.display());
                    return Some(db);
                }
            }
        }
    }
    if let Some(u) = url {
        let u = u.to_string();
        let target = base_dir.join("ASN.mmdb");
        info!("正在从远程拉取 asn: {u}");
        let res = tokio::task::spawn_blocking(move || fetch_remote_binary(&u, "vpcore/asn")).await;
        if let Ok(Ok(bytes)) = res {
            let _ = std::fs::write(&target, &bytes);
            if let Ok(db) = vp_rule::asn::AsnDb::load(&target) {
                info!("asn 远程拉取成功并已写入: {}", target.display());
                return Some(db);
            }
        }
    }
    info!("未找到 ASN 数据库文件 (ASN.mmdb / GeoLite2-ASN.mmdb)，IP-ASN 规则将优雅跳过");
    None
}

#[cfg(test)]
mod tests;

#[tokio::test]
async fn refresh_dedup_preserves_next_batch_and_last_success() {
    use vp_rule::provider::{Behavior, RuleSet};
    let event = |i: u8| ProviderRefreshEvent {
        name: "test".into(),
        fetched: if i % 2 == 0 {
            Ok((
                RuleSet::parse_lenient(b"payload:\n  - example.com\n", Behavior::Domain).unwrap(),
                vec![i],
            ))
        } else {
            Err("failed".into())
        },
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel(20);
    for i in 1..=16 {
        tx.try_send(event(i)).unwrap();
    }
    drop(tx);
    let batch = collect_refreshes(event(0), &mut rx).await;
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].fetched.as_ref().unwrap().1, [14]);
    assert_eq!(rx.recv().await.unwrap().fetched.unwrap().1, [16]);
}
