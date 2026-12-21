//! 策略组：selector / url-test / fallback / load-balance / relay。
//! 组本身实现 Outbound，天然支持嵌套（构建期保证无环）。

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, info, warn};

use vp_common::{DstAddr, Error, Result};
use vp_core::{Outbound, PacketConn, ProxyStream, Session};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupType {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Relay,
}

impl GroupType {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupType::Select => "Selector",
            GroupType::UrlTest => "URLTest",
            GroupType::Fallback => "Fallback",
            GroupType::LoadBalance => "LoadBalance",
            GroupType::Relay => "Relay",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LbStrategy {
    RoundRobin,
    ConsistentHash,
}

#[derive(Debug, Clone)]
pub struct GroupSpec {
    pub name: String,
    pub ty: GroupType,
    pub members: Vec<String>,
    pub test_url: Option<String>,
    pub interval: u64,
    pub tolerance: u32,
    pub lazy: bool,
    pub lb_strategy: LbStrategy,
    pub filter: Option<String>,
    pub exclude_filter: Option<String>,
    pub fallback: Option<String>,
    /// 启动预选成员（配置里的 `default`）
    pub default: Option<String>,
}

impl GroupSpec {
    pub fn new(name: impl Into<String>, ty: GroupType, members: Vec<String>) -> Self {
        Self {
            name: name.into(),
            ty,
            members,
            test_url: None,
            interval: 300,
            tolerance: 0,
            lazy: true,
            lb_strategy: LbStrategy::RoundRobin,
            filter: None,
            exclude_filter: None,
            fallback: None,
            default: None,
        }
    }
}

/// 将配置中的组定义转为 GroupSpec
pub fn group_spec(g: &vp_config::GroupCfg) -> GroupSpec {
    let ty = match g.kind {
        vp_config::GroupKind::Select => GroupType::Select,
        vp_config::GroupKind::UrlTest => GroupType::UrlTest,
        vp_config::GroupKind::Fallback => GroupType::Fallback,
        vp_config::GroupKind::LoadBalance => GroupType::LoadBalance,
        vp_config::GroupKind::Relay => GroupType::Relay,
    };
    GroupSpec {
        name: g.name.clone(),
        ty,
        members: g.proxies.clone(),
        test_url: g.url.clone(),
        interval: g.interval.unwrap_or(300),
        tolerance: g.tolerance.unwrap_or(0),
        lazy: g.lazy.unwrap_or(true),
        lb_strategy: match g.strategy.as_deref() {
            Some("consistent-hashing") => LbStrategy::ConsistentHash,
            _ => LbStrategy::RoundRobin,
        },
        filter: g.filter.clone(),
        exclude_filter: g.exclude_filter.clone(),
        fallback: g.fallback.clone(),
        default: g.default.clone(),
    }
}

pub struct Group {
    name: Arc<str>,
    ty: GroupType,
    members: Vec<Arc<dyn Outbound>>,
    member_names: Vec<Arc<str>>,
    select_now: AtomicUsize,
    rr_counter: AtomicU32,
    /// url-test/fallback 当前选择
    selected: AtomicUsize,
    alive: Mutex<Vec<bool>>,
    delay_ms: Mutex<Vec<Option<u32>>>,
    test_url: String,
    interval: u64,
    tolerance: u32,
    lazy: bool,
    lb_strategy: LbStrategy,
    fallback: Option<Arc<dyn Outbound>>,
}

impl Group {
    /// 构建组（成员必须已解析为 Outbound）
    pub fn new(
        spec: GroupSpec,
        members: Vec<Arc<dyn Outbound>>,
        fallback: Option<Arc<dyn Outbound>>,
    ) -> Arc<Self> {
        let member_names: Vec<Arc<str>> = members.iter().map(|m| m.name().into()).collect();
        let n = members.len();
        let initial = spec
            .default
            .as_deref()
            .and_then(|name| member_names.iter().position(|n| &**n == name))
            .unwrap_or(0);
        Arc::new(Group {
            name: spec.name.into(),
            ty: spec.ty,
            members,
            member_names,
            select_now: AtomicUsize::new(initial),
            rr_counter: AtomicU32::new(0),
            selected: AtomicUsize::new(initial),
            alive: Mutex::new(vec![false; n]),
            delay_ms: Mutex::new(vec![None; n]),
            test_url: spec
                .test_url
                .unwrap_or_else(|| "http://www.gstatic.com/generate_204".into()),
            interval: spec.interval.max(30),
            tolerance: spec.tolerance,
            lazy: spec.lazy,
            lb_strategy: spec.lb_strategy,
            fallback,
        })
    }

    pub fn name(&self) -> Arc<str> {
        self.name.clone()
    }

    pub fn ty(&self) -> GroupType {
        self.ty
    }

    pub fn member_names(&self) -> &[Arc<str>] {
        &self.member_names
    }

    /// 选择下标（Relay 无单选概念，恒 0）
    fn pick_index(&self, sess: &Session) -> usize {
        let n = self.members.len();
        if n == 0 {
            return 0;
        }
        match self.ty {
            GroupType::Select => {
                let i = self.select_now.load(Ordering::Relaxed);
                i.min(n - 1)
            }
            GroupType::UrlTest | GroupType::Fallback => {
                let i = self.selected.load(Ordering::Relaxed);
                i.min(n - 1)
            }
            GroupType::LoadBalance => match self.lb_strategy {
                LbStrategy::RoundRobin => {
                    (self.rr_counter.fetch_add(1, Ordering::Relaxed) as usize) % n
                }
                LbStrategy::ConsistentHash => {
                    let key = match &sess.dst.host {
                        vp_common::Host::Domain(d) => d.as_str(),
                        vp_common::Host::Ip(ip) => {
                            // 简单 FNV：固定数组栈上完成，热路径零堆分配
                            let b: [u8; 16] = match ip {
                                std::net::IpAddr::V4(v) => {
                                    let o = v.octets();
                                    [o[0], o[1], o[2], o[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
                                }
                                std::net::IpAddr::V6(v) => v.octets(),
                            };
                            return fnv_index(&b, n);
                        }
                    };
                    fnv_index(key.as_bytes(), n)
                }
            },
            GroupType::Relay => 0,
        }
    }

    /// 当前生效成员
    pub fn pick(&self, sess: &Session) -> Arc<dyn Outbound> {
        if self.members.is_empty() {
            if let Some(ref fb) = self.fallback {
                return fb.clone();
            }
            return Arc::new(EmptyOutbound(self.name.clone()));
        }
        let i = self.pick_index(sess);
        self.members[i.min(self.members.len() - 1)].clone()
    }

    // ---------------- API 操作 ----------------

    /// selector 手动切换
    pub fn set_selected(&self, member: &str) -> bool {
        if self.ty != GroupType::Select {
            return false;
        }
        if let Some(i) = self.member_names.iter().position(|n| &**n == member) {
            self.select_now.store(i, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// 取消策略组固定选中 / 重置选择
    pub fn unfix_selected(&self) -> bool {
        match self.ty {
            GroupType::Select => {
                self.select_now.store(0, Ordering::Relaxed);
                true
            }
            GroupType::UrlTest | GroupType::Fallback => {
                self.selected.store(0, Ordering::Relaxed);
                true
            }
            _ => true,
        }
    }

    pub fn test_url(&self) -> &str {
        &self.test_url
    }

    pub fn fallback(&self) -> Option<Arc<dyn Outbound>> {
        self.fallback.clone()
    }

    pub fn selected_name(&self) -> Arc<str> {
        if self.member_names.is_empty() {
            return self
                .fallback
                .as_ref()
                .map(|fb| fb.name().into())
                .unwrap_or_else(|| "EMPTY".into());
        }
        let n = self.member_names.len();
        match self.ty {
            GroupType::Select => {
                let i = self.select_now.load(Ordering::Relaxed);
                self.member_names[i.min(n - 1)].clone()
            }
            _ => {
                let i = self.selected.load(Ordering::Relaxed);
                self.member_names[i.min(n - 1)].clone()
            }
        }
    }

    pub fn member_states(&self) -> Vec<(Arc<str>, Option<u32>, bool)> {
        let alive = self.alive.lock().unwrap();
        let delay = self.delay_ms.lock().unwrap();
        self.member_names
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), delay[i], alive[i]))
            .collect()
    }

    /// Manual group tests use only this round's successful samples. Keep the
    /// parent selector on this group so periodic checks can still move it.
    pub fn select_fastest_probe(&self, delay: impl Fn(&str) -> Option<u64>) {
        if self.ty != GroupType::UrlTest {
            return;
        }
        let best = self
            .member_names
            .iter()
            .enumerate()
            .filter_map(|(i, name)| {
                if matches!(name.as_ref(), "DIRECT" | "REJECT") {
                    return None;
                }
                delay(name).filter(|ms| *ms > 0).map(|ms| (ms, i))
            })
            .min();
        if let Some((_, index)) = best {
            self.selected.store(index, Ordering::Relaxed);
        }
    }

    /// 手动触发全部成员测速（API delay 接口）
    pub async fn url_test_all(&self) {
        self.probe_all().await;
    }

    /// 单成员测速（支持指定自定义 URL 与超时）
    pub async fn url_test_member_with_options(
        &self,
        member: &str,
        url: Option<&str>,
        timeout: Option<Duration>,
    ) -> Result<u32> {
        let i = self
            .member_names
            .iter()
            .position(|n| &**n == member)
            .ok_or_else(|| Error::Other(format!("成员 {member:?} 不存在")))?;
        let target_url = url.unwrap_or(&self.test_url);
        let timeout_dur = timeout.unwrap_or_else(|| Duration::from_secs(5));
        let ms = url_test_outbound_with_timeout(&self.members[i], target_url, timeout_dur).await;
        let (ok, res_ms) = match ms {
            Ok(dur_ms) => (true, dur_ms),
            Err(_) => (false, 0),
        };
        {
            let mut alive = self.alive.lock().unwrap();
            let mut delay = self.delay_ms.lock().unwrap();
            alive[i] = ok;
            delay[i] = if ok { Some(res_ms) } else { None };
        }
        if ok {
            Ok(res_ms)
        } else {
            Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "测速失败",
            )))
        }
    }

    /// 单成员测速（返回毫秒）
    pub async fn url_test_member(&self, member: &str) -> Result<u32> {
        self.url_test_member_with_options(member, None, None).await
    }

    /// 外部单节点测速完成后，将结果回填至包含该成员的策略组状态表
    pub fn record_member_probe_result(&self, member: &str, result_ms: Option<u32>) {
        if let Some(i) = self.member_names.iter().position(|n| &**n == member) {
            let mut alive = self.alive.lock().unwrap();
            let mut delay = self.delay_ms.lock().unwrap();
            alive[i] = result_ms.is_some();
            delay[i] = result_ms;
        }
    }

    /// 启动后台健康检查（url-test / fallback 且非 lazy）。
    /// 返回任务句柄：Router 被热替换时由持有方 abort，否则旧组任务永久滞留
    /// （热更新泄漏：任务持有 Arc<Group>，旧 Router 永远无法释放）。
    pub fn start_health_checks(
        self: &Arc<Self>,
        group_index: usize,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if self.ty != GroupType::UrlTest && self.ty != GroupType::Fallback {
            return None;
        }
        let g = self.clone();
        Some(tokio::spawn(async move {
            // lazy 策略组不主动发起全量首轮探活，只有在真实请求触发或手动测速时才探活；
            // 避免 49 个甚至更多策略组在启动时并发雪崩。
            if g.lazy {
                return;
            }
            // 针对非 lazy 组按序号错峰启动（每组错开 150ms）
            if group_index > 0 {
                tokio::time::sleep(Duration::from_millis((group_index as u64) * 150)).await;
            }
            g.probe_all().await;
            loop {
                tokio::time::sleep(Duration::from_secs(g.interval)).await;
                g.probe_all().await;
            }
        }))
    }

    async fn probe_all(&self) {
        let n = self.members.len();
        if n == 0 {
            return;
        }
        let target = match ProbeTarget::build(&self.test_url) {
            Ok(t) => Arc::new(t),
            Err(e) => {
                warn!("策略组 {} 测速 URL 非法: {e}", self.name);
                return;
            }
        };
        let semaphore = global_probe_semaphore().clone();
        let members = Arc::new(self.members.clone());
        let next = Arc::new(AtomicUsize::new(0));
        // 无锁原子结果表：u32::MAX 代表失败/未完成，彻底消除每次写结果时的 Mutex 锁竞争
        let results: Arc<Vec<AtomicU32>> =
            Arc::new((0..n).map(|_| AtomicU32::new(u32::MAX)).collect());
        let workers = n.min(PROBE_WORKERS);
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let (members, target, next, sem, results) = (
                members.clone(),
                target.clone(),
                next.clone(),
                semaphore.clone(),
                results.clone(),
            );
            handles.push(tokio::spawn(async move {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= members.len() {
                        break;
                    }
                    let m = members[i].clone();
                    // 并发名额与探测共享同一超时预算：排不上队按失败处理，不无限等待
                    let budget = Duration::from_secs(5);
                    let deadline = tokio::time::Instant::now() + budget;
                    let _permit = match tokio::time::timeout_at(deadline, sem.acquire()).await {
                        Ok(Ok(p)) => Some(p),
                        _ => {
                            results[i].store(u32::MAX, Ordering::Relaxed);
                            continue;
                        }
                    };
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let ms = match probe_target(&m, &target, left).await {
                        Ok(d) => (d.as_millis() as u32).max(1),
                        Err(_) => u32::MAX,
                    };
                    results[i].store(ms, Ordering::Relaxed);
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        let results: Vec<Option<u32>> = results
            .iter()
            .map(|a| {
                let v = a.load(Ordering::Relaxed);
                if v == u32::MAX { None } else { Some(v) }
            })
            .collect();
        self.apply_probe_results(&results);
    }

    fn apply_probe_results(&self, results: &[Option<u32>]) {
        {
            let mut alive = self.alive.lock().unwrap();
            for (i, r) in results.iter().enumerate() {
                alive[i] = r.is_some();
            }
            let mut delay = self.delay_ms.lock().unwrap();
            for (i, r) in results.iter().enumerate() {
                delay[i] = *r;
            }
        }
        match self.ty {
            GroupType::UrlTest => {
                // 容差滞回：仅当新最优显著优于当前选择时切换
                let cur = self.selected.load(Ordering::Relaxed);
                let cur_ms = self.delay_ms.lock().unwrap()[cur];
                let mut best: Option<(usize, u32)> = None;
                for (i, r) in results.iter().enumerate() {
                    if let Some(ms) = r {
                        if best.is_none_or(|(_, b)| *ms < b) {
                            best = Some((i, *ms));
                        }
                    }
                }
                if let Some((bi, bms)) = best {
                    let switch = match cur_ms {
                        Some(cm) => bms + self.tolerance < cm,
                        None => true,
                    };
                    if switch {
                        debug!(
                            "组 {} url-test 切换 -> {}",
                            self.name, self.member_names[bi]
                        );
                        self.selected.store(bi, Ordering::Relaxed);
                    }
                }
            }
            GroupType::Fallback => {
                // 按顺序取第一个存活
                let cur = self.selected.load(Ordering::Relaxed);
                let target = results.iter().position(|r| r.is_some());
                if let Some(ti) = target {
                    if ti != cur {
                        debug!(
                            "组 {} fallback 切换 -> {}",
                            self.name, self.member_names[ti]
                        );
                        self.selected.store(ti, Ordering::Relaxed);
                    }
                }
            }
            _ => {}
        }
    }

    /// 链式建链：client → a → b → ... → last → dst
    async fn connect_relay(&self, sess: &Session, dst: &DstAddr) -> Result<Box<dyn ProxyStream>> {
        let n = self.members.len();
        let second_addr: DstAddr = self.members[1]
            .remote_addr()
            .map(|(h, p)| DstAddr::new(h, p))
            .ok_or_else(|| Error::Unsupported("relay 成员缺少服务器地址".into()))?;
        let mut stream = self.members[0].connect_stream(sess, &second_addr).await?;
        for (i, member) in self.members.iter().enumerate().skip(1) {
            let next_addr: DstAddr = if i + 1 < n {
                member
                    .remote_addr()
                    .map(|(h, p)| DstAddr::new(h, p))
                    .ok_or_else(|| Error::Unsupported("relay 成员缺少服务器地址".into()))?
            } else {
                dst.clone()
            };
            stream = member.connect_over(sess, &next_addr, stream).await?;
        }
        Ok(stream)
    }
}

fn fnv64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Jump Consistent Hash（Google 论文原式）：一致性哈希的 O(1) 整数实现——
/// 成员数 n 增减时每个 key 仅以 ~1/n 概率迁移（旧取模方案会全量洗牌，
/// 造成 LB 组下 UDP NAT 会话大面积漂移、游戏/QUIC 断流）。
fn jump_index(key: u64, n: usize) -> usize {
    let mut k = key;
    let mut b: i64 = -1;
    let mut j: i64 = 0;
    while j < n as i64 {
        b = j;
        k = k.wrapping_mul(2862933555777941757).wrapping_add(1);
        j = ((b as f64 + 1.0) * (2147483648.0 / ((k >> 33) as f64 + 1.0))) as i64;
    }
    b as usize
}

fn fnv_index(bytes: &[u8], n: usize) -> usize {
    jump_index(fnv64(bytes), n.max(1))
}

/// 预编译的单次测速目标与报文，避免在批量测速循环中对每个节点重复解析 URL 和格式化 HTTP 报文
#[derive(Clone, Debug)]
pub struct ProbeTarget {
    pub host: String,
    pub port: u16,
    pub dst: DstAddr,
    pub is_https: bool,
    pub req_bytes: Arc<Vec<u8>>,
}

impl ProbeTarget {
    pub fn build(url: &str) -> Result<Self> {
        let (host, port, path) = parse_test_url(url)?;
        let is_https = port == 443 || url.starts_with("https://");
        let dst = DstAddr::new(host.clone(), port);
        // 使用标准 GET 请求，避免部分 204 端点（如 Cloudflare）对 HEAD 请求返回 405 或断开连接
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: vpcore/health\r\nConnection: close\r\n\r\n"
        );
        Ok(Self {
            host,
            port,
            dst,
            is_https,
            req_bytes: Arc::new(req.into_bytes()),
        })
    }
}

pub const PROBE_WORKERS: usize = 32;

fn probe_plan(host: &str, remaining: Duration) -> (Duration, Option<&'static str>) {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let matches = |domain: &str| {
        host == domain || host.strip_suffix(domain).is_some_and(|s| s.ends_with('.'))
    };
    let fallback = if matches("gstatic.com") || matches("google.com") {
        "http://cp.cloudflare.com/generate_204"
    } else if matches("cloudflare.com") {
        "http://www.gstatic.com/generate_204"
    } else {
        return (remaining, None);
    };
    (
        remaining
            .mul_f64(0.7)
            .max(Duration::from_millis(200))
            .min(remaining),
        Some(fallback),
    )
}

#[test]
fn custom_probe_uses_entire_budget() {
    let duration = Duration::from_secs(5);
    for host in ["notgoogle.com", "google.com.invalid", "custom.test"] {
        assert_eq!(probe_plan(host, duration), (duration, None));
    }
    for host in ["WWW.GSTATIC.COM.", "google.com", "cp.cloudflare.com"] {
        let (primary, backup) = probe_plan(host, duration);
        assert_eq!(primary, Duration::from_millis(3500));
        assert!(backup.is_some());
    }
}

/// 对任意独立出站节点执行 URL 延迟探测（返回毫秒，支持自定义超时与容灾回退）
///
/// 超时为**整次测速**的总预算：主目标用掉多少，备用目标就只剩多少，
/// 不再让"主目标 + 备用目标"各吃一个完整超时（5 秒配置实际拖到 10 秒）。
pub async fn url_test_outbound_with_timeout(
    o: &Arc<dyn Outbound>,
    url: &str,
    timeout: Duration,
) -> Result<u32> {
    let target = ProbeTarget::build(url)?;
    let deadline = tokio::time::Instant::now() + timeout;
    // Queue time counts towards the same deadline as both attempts.
    let sem = global_probe_semaphore().clone();
    let _permit = match tokio::time::timeout_at(deadline, sem.acquire()).await {
        Ok(Ok(p)) => Some(p),
        _ => {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "probe: 并发名额等待超时",
            )));
        }
    };

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    let (primary_budget, fallback_url) = probe_plan(&target.host, remaining);
    match probe_target(o, &target, primary_budget).await {
        Ok(d) => Ok((d.as_millis() as u32).max(1)),
        Err(primary_err) => {
            // 备用目标只能用剩下的预算
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left < Duration::from_millis(50) {
                return Err(primary_err);
            }
            if let Some(fb) = fallback_url {
                if let Ok(fb_target) = ProbeTarget::build(fb) {
                    if let Ok(d) = probe_target(o, &fb_target, left).await {
                        return Ok((d.as_millis() as u32).max(1));
                    }
                }
            }
            Err(primary_err)
        }
    }
}

/// 对任意独立出站节点执行 URL 延迟探测（返回毫秒，默认 5 秒超时）
pub async fn url_test_outbound(o: &Arc<dyn Outbound>, url: &str) -> Result<u32> {
    url_test_outbound_with_timeout(o, url, Duration::from_secs(5)).await
}

/// 通过预编译的目标与静态字节高效探测指定出站（零格式化开销，精准计时）
async fn probe_target(
    o: &Arc<dyn Outbound>,
    target: &ProbeTarget,
    timeout: Duration,
) -> Result<Duration> {
    tokio::time::timeout(timeout, async {
        let sess = Session::new_tcp("healthcheck".into(), None, target.dst.clone());
        let started = std::time::Instant::now();
        let stream = o.connect_stream(&sess, &target.dst).await?;
        let mut stream: Box<dyn ProxyStream> = if target.is_https {
            vp_transport::tls::connect_tls(stream, &target.host, false, None).await?
        } else {
            stream
        };
        stream.write_all(&target.req_bytes).await?;
        stream.flush().await?;
        // 读到响应头结束为止（此前只读 1 字节：被劫持的拦截页/403 响应也算"活着"）
        let mut head = Vec::with_capacity(512);
        let mut chunk = [0u8; 512];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(Error::Io(std::io::Error::other(
                    "probe: 连接在响应头结束前被对端关闭",
                )));
            }
            head.extend_from_slice(&chunk[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 8192 {
                break;
            }
        }
        // 解析状态行 "HTTP/1.x NNN ..."：仅 2xx/3xx 视为健康
        let line_end = head
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(head.len().min(255));
        let status_line = String::from_utf8_lossy(&head[..line_end]);
        let code = status_line
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok());
        match code {
            Some(c) if (200..400).contains(&c) => {}
            Some(c) => {
                return Err(Error::Io(std::io::Error::other(format!(
                    "probe: HTTP {c}（{status_line}）"
                ))));
            }
            None => {
                return Err(Error::Io(std::io::Error::other(format!(
                    "probe: 响应非 HTTP 格式（{status_line}）"
                ))));
            }
        }
        Ok(started.elapsed())
    })
    .await
    .map_err(|_| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "probe timeout",
        ))
    })?
}

static PROBE_SEMAPHORE: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
fn global_probe_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    PROBE_SEMAPHORE.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(PROBE_WORKERS)))
}

fn parse_test_url(url: &str) -> Result<(String, u16, String)> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or(Error::Config("测速 URL 非法".into()))?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h.to_string(), p.parse().unwrap_or(default_port))
        }
        _ => (hostport.to_string(), default_port),
    };
    Ok((host, port, path.to_string()))
}

// 组自身即出站
#[async_trait]
impl Outbound for Group {
    fn name(&self) -> &str {
        &self.name
    }

    async fn connect_stream(&self, sess: &Session, dst: &DstAddr) -> Result<Box<dyn ProxyStream>> {
        if self.members.is_empty() {
            if let Some(ref fb) = self.fallback {
                return fb.connect_stream(sess, dst).await;
            }
            return Err(Error::Unsupported(format!(
                "组 {} 无成员且未配置 fallback",
                self.name
            )));
        }
        if self.ty == GroupType::Relay {
            if self.members.len() == 1 {
                return self.members[0].connect_stream(sess, dst).await;
            }
            return self.connect_relay(sess, dst).await;
        }

        let primary_idx = self.pick_index(sess);
        let primary = self.members[primary_idx.min(self.members.len() - 1)].clone();
        match primary.connect_stream(sess, dst).await {
            Ok(stream) => Ok(stream),
            Err(first_err) => {
                if (self.ty == GroupType::UrlTest || self.ty == GroupType::Fallback)
                    && self.members.len() > 1
                {
                    warn!(
                        "组 {} 选定节点 {} 连接失败: {first_err}，自动故障转移...",
                        self.name, self.member_names[primary_idx]
                    );
                    {
                        let mut alive = self.alive.lock().unwrap();
                        if primary_idx < alive.len() {
                            alive[primary_idx] = false;
                        }
                    }

                    // 优先选择健康检查确认存活的节点，并限制单次连接重试不超过 2 次，
                    // 避免大量连续超时拖垮客户端连接导致 ERR_TUNNEL_CONNECTION_FAILED
                    let candidates: Vec<usize> = {
                        let alive = self.alive.lock().unwrap();
                        let mut alives = Vec::new();
                        let mut others = Vec::new();
                        for (idx, _) in self.members.iter().enumerate() {
                            if idx == primary_idx {
                                continue;
                            }
                            if alive.get(idx).copied().unwrap_or(false) {
                                alives.push(idx);
                            } else {
                                others.push(idx);
                            }
                        }
                        alives.extend(others);
                        alives.into_iter().take(2).collect()
                    };

                    for idx in candidates {
                        let member = &self.members[idx];
                        match member.connect_stream(sess, dst).await {
                            Ok(stream) => {
                                info!(
                                    "组 {} 故障转移成功 -> {}",
                                    self.name, self.member_names[idx]
                                );
                                self.selected.store(idx, Ordering::Relaxed);
                                {
                                    let mut alive = self.alive.lock().unwrap();
                                    if idx < alive.len() {
                                        alive[idx] = true;
                                    }
                                }
                                return Ok(stream);
                            }
                            Err(e) => {
                                warn!(
                                    "组 {} 备用节点 {} 连接失败: {e}",
                                    self.name, self.member_names[idx]
                                );
                            }
                        }
                    }
                }
                if let Some(ref fb) = self.fallback {
                    warn!(
                        "组 {} 全部成员连接失败: {first_err}，尝试回退至 fallback 出站 {}",
                        self.name,
                        fb.name()
                    );
                    if let Ok(stream) = fb.connect_stream(sess, dst).await {
                        return Ok(stream);
                    }
                }
                Err(first_err)
            }
        }
    }

    async fn connect_over(
        &self,
        sess: &Session,
        dst: &DstAddr,
        underlying: Box<dyn ProxyStream>,
    ) -> Result<Box<dyn ProxyStream>> {
        // 组作为链中的一环：仅叶子协议支持；relay 嵌套走首个成员
        let member = self.pick(sess);
        member.connect_over(sess, dst, underlying).await
    }

    fn support_udp(&self) -> bool {
        if self.members.is_empty() {
            return self.fallback.as_ref().is_some_and(|fb| fb.support_udp());
        }
        match self.ty {
            GroupType::Relay => self.members.iter().all(|m| m.support_udp()),
            GroupType::Select => {
                let i = self.select_now.load(Ordering::Relaxed);
                self.members
                    .get(i.min(self.members.len() - 1))
                    .is_some_and(|m| m.support_udp())
            }
            _ => self.members.iter().any(|m| m.support_udp()),
        }
    }

    async fn connect_packet(&self, sess: &Session, dst: &DstAddr) -> Result<Box<dyn PacketConn>> {
        if self.members.is_empty() {
            if let Some(ref fb) = self.fallback {
                return fb.connect_packet(sess, dst).await;
            }
            return Err(Error::Unsupported(format!(
                "组 {} 无成员且未配置 fallback",
                self.name
            )));
        }
        match self.pick_udp(sess).connect_packet(sess, dst).await {
            Ok(c) => Ok(c),
            Err(e) => {
                if let Some(ref fb) = self.fallback {
                    warn!(
                        "组 {} UDP 连接失败: {e}，尝试 fallback 出站 {}",
                        self.name,
                        fb.name()
                    );
                    if let Ok(c) = fb.connect_packet(sess, dst).await {
                        return Ok(c);
                    }
                }
                Err(e)
            }
        }
    }
}

struct EmptyOutbound(Arc<str>);

#[async_trait]
impl Outbound for EmptyOutbound {
    fn name(&self) -> &str {
        &self.0
    }

    async fn connect_stream(
        &self,
        _sess: &Session,
        _dst: &DstAddr,
    ) -> Result<Box<dyn ProxyStream>> {
        Err(Error::Unsupported(format!("策略组 {} 无可用成员", self.0)))
    }

    async fn connect_over(
        &self,
        _sess: &Session,
        _dst: &DstAddr,
        _underlying: Box<dyn ProxyStream>,
    ) -> Result<Box<dyn ProxyStream>> {
        Err(Error::Unsupported(format!("策略组 {} 无可用成员", self.0)))
    }

    fn support_udp(&self) -> bool {
        false
    }

    async fn connect_packet(&self, _sess: &Session, _dst: &DstAddr) -> Result<Box<dyn PacketConn>> {
        Err(Error::Unsupported(format!("策略组 {} 无可用成员", self.0)))
    }
}

impl Group {
    /// select 组当前选中的成员
    pub fn selected_member(&self) -> Option<Arc<dyn Outbound>> {
        if self.members.is_empty() {
            return self.fallback.clone();
        }
        let i = self.select_now.load(Ordering::Relaxed);
        self.members.get(i.min(self.members.len() - 1)).cloned()
    }

    /// 按会话网络类型取实际生效的成员（TCP 走 pick，UDP 走 pick_udp）；连接表 / 日志展示用
    pub fn pick_for(&self, sess: &Session) -> Arc<dyn Outbound> {
        match sess.network {
            vp_core::Network::Udp => self.pick_udp(sess),
            vp_core::Network::Tcp => self.pick(sess),
        }
    }

    /// UDP 选成员：url-test / fallback / load-balance 当前成员不支持 UDP（如 http 节点）时，
    /// 改用支持 UDP 的成员——存活的优先；url-test 取延迟最低，其余按配置顺序。
    /// 同 sing-box urltest 按网络类型分别择优；否则"首个成员是 http 节点"的常见分组里 UDP 永远失败。
    pub(crate) fn pick_udp(&self, sess: &Session) -> Arc<dyn Outbound> {
        let picked = self.pick(sess);
        if picked.support_udp() || matches!(self.ty, GroupType::Select | GroupType::Relay) {
            return picked;
        }
        let alive = self.alive.lock().unwrap().clone();
        let delay = self.delay_ms.lock().unwrap().clone();
        self.members
            .iter()
            .enumerate()
            .filter(|(_, m)| m.support_udp())
            .min_by_key(|&(i, _)| {
                let is_alive = alive.get(i).copied().unwrap_or(false);
                let ms = match self.ty {
                    GroupType::UrlTest => delay.get(i).copied().flatten().unwrap_or(u32::MAX),
                    _ => 0,
                };
                (!is_alive, ms)
            })
            .map(|(_, m)| m.clone())
            .unwrap_or(picked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct MockOutbound {
        name: Arc<str>,
        remote: Option<(String, u16)>,
        connects: AtomicUsize,
        overs: AtomicUsize,
        udp: bool,
        packets: AtomicUsize,
    }

    impl MockOutbound {
        fn new(name: &str) -> Arc<Self> {
            Self::with_udp(name, false)
        }

        fn with_udp(name: &str, udp: bool) -> Arc<Self> {
            Arc::new(MockOutbound {
                name: name.into(),
                remote: Some((format!("{}.mock", name), 1080)),
                connects: AtomicUsize::new(0),
                overs: AtomicUsize::new(0),
                udp,
                packets: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl Outbound for MockOutbound {
        fn name(&self) -> &str {
            &self.name
        }

        async fn connect_stream(
            &self,
            _sess: &Session,
            _dst: &DstAddr,
        ) -> Result<Box<dyn ProxyStream>> {
            self.connects.fetch_add(1, Ordering::Relaxed);
            let (a, _b) = tokio::io::duplex(4096);
            Ok(Box::new(a))
        }

        async fn connect_over(
            &self,
            _sess: &Session,
            _dst: &DstAddr,
            underlying: Box<dyn ProxyStream>,
        ) -> Result<Box<dyn ProxyStream>> {
            self.overs.fetch_add(1, Ordering::Relaxed);
            Ok(underlying)
        }

        fn support_udp(&self) -> bool {
            self.udp
        }

        async fn connect_packet(
            &self,
            _sess: &Session,
            _dst: &DstAddr,
        ) -> Result<Box<dyn PacketConn>> {
            self.packets.fetch_add(1, Ordering::Relaxed);
            Err(Error::Unsupported("mock".into()))
        }

        fn remote_addr(&self) -> Option<(String, u16)> {
            self.remote.clone()
        }
    }

    fn group(ty: GroupType, members: &[Arc<MockOutbound>]) -> Arc<Group> {
        Group::new(
            GroupSpec::new(
                "G",
                ty,
                members.iter().map(|m| m.name.to_string()).collect(),
            ),
            members
                .iter()
                .map(|m| m.clone() as Arc<dyn Outbound>)
                .collect(),
            None,
        )
    }

    /// 回归：分组首个成员不支持 UDP（如 http 节点）时，url-test / fallback 的 UDP 不能跟着失败
    #[tokio::test]
    async fn udp_skips_members_without_udp() {
        let http = MockOutbound::with_udp("http", false);
        let hy2 = MockOutbound::with_udp("hy2", true);
        let naive = MockOutbound::with_udp("naive", true);
        let members = [http.clone(), hy2.clone(), naive.clone()];
        let udp_sess = Session::new_udp("t".into(), None, dst());

        // fallback：无探活结果 → 按顺序取第一个支持 UDP 的
        let fb = group(GroupType::Fallback, &members);
        assert!(fb.support_udp());
        let _ = fb.connect_packet(&udp_sess, &dst()).await;
        assert_eq!(hy2.packets.load(Ordering::Relaxed), 1);
        assert_eq!(http.packets.load(Ordering::Relaxed), 0);
        // 有探活结果 → 存活优先
        fb.apply_probe_results(&[Some(10), None, Some(30)]);
        let _ = fb.connect_packet(&udp_sess, &dst()).await;
        assert_eq!(naive.packets.load(Ordering::Relaxed), 1);

        // url-test：存活成员里取延迟最低的
        let ut = group(GroupType::UrlTest, &members);
        ut.apply_probe_results(&[Some(5), Some(80), Some(40)]);
        let _ = ut.connect_packet(&udp_sess, &dst()).await;
        assert_eq!(naive.packets.load(Ordering::Relaxed), 2);

        // select：尊重手动选择，不偷换成员
        let sel = group(GroupType::Select, &members);
        assert!(!sel.support_udp(), "选中的 http 节点不支持 UDP");
        let _ = sel.connect_packet(&udp_sess, &dst()).await;
        assert_eq!(http.packets.load(Ordering::Relaxed), 1);
        assert!(sel.set_selected("hy2"));
        assert!(sel.support_udp());
    }

    fn dst() -> DstAddr {
        DstAddr::new("target.com", 443)
    }

    fn sess() -> Session {
        Session::new_tcp("test".into(), None, dst())
    }

    /// 固定应答指定 HTTP 状态行的假出站（probe_target 状态码语义回归用）
    struct HttpStatusOutbound {
        name: Arc<str>,
        response: &'static str,
    }

    #[async_trait]
    impl Outbound for HttpStatusOutbound {
        fn name(&self) -> &str {
            &self.name
        }

        async fn connect_stream(
            &self,
            _sess: &Session,
            _dst: &DstAddr,
        ) -> Result<Box<dyn ProxyStream>> {
            let (a, mut b) = tokio::io::duplex(4096);
            let resp = self.response.to_string();
            tokio::spawn(async move {
                let _ = b.write_all(resp.as_bytes()).await;
                // drop(b) → EOF
            });
            Ok(Box::new(a))
        }

        async fn connect_over(
            &self,
            _sess: &Session,
            _dst: &DstAddr,
            underlying: Box<dyn ProxyStream>,
        ) -> Result<Box<dyn ProxyStream>> {
            Ok(underlying)
        }

        fn support_udp(&self) -> bool {
            false
        }

        async fn connect_packet(
            &self,
            _sess: &Session,
            _dst: &DstAddr,
        ) -> Result<Box<dyn PacketConn>> {
            Err(Error::Unsupported("mock".into()))
        }

        fn remote_addr(&self) -> Option<(String, u16)> {
            None
        }
    }

    fn probe_target_of() -> ProbeTarget {
        ProbeTarget {
            host: "probe.local".into(),
            port: 80,
            dst: DstAddr::new("probe.local", 80),
            is_https: false,
            req_bytes: Arc::new(
                b"HEAD / HTTP/1.1\r\nHost: probe.local\r\nConnection: close\r\n\r\n".to_vec(),
            ),
        }
    }

    /// 回归（审计 A3）：探测必须解析 HTTP 状态码——2xx/3xx 才算活，
    /// 4xx/5xx/非 HTTP 一律判死。此前只读 1 字节，403/拦截页也算健康。
    #[tokio::test]
    async fn probe_accepts_2xx_3xx_rejects_4xx_5xx_and_garbage() {
        let target = probe_target_of();

        let o204 = Arc::new(HttpStatusOutbound {
            name: "o204".into(),
            response: "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        });
        assert!(
            probe_target(
                &(o204 as Arc<dyn Outbound>),
                &target,
                Duration::from_secs(5)
            )
            .await
            .is_ok(),
            "204 必须判活"
        );

        let o302 = Arc::new(HttpStatusOutbound {
            name: "o302".into(),
            response: "HTTP/1.1 302 Found\r\nLocation: /r\r\n\r\n",
        });
        assert!(
            probe_target(
                &(o302 as Arc<dyn Outbound>),
                &target,
                Duration::from_secs(5)
            )
            .await
            .is_ok(),
            "3xx 重定向应判活"
        );

        let o403 = Arc::new(HttpStatusOutbound {
            name: "o403".into(),
            response: "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
        });
        let err = probe_target(
            &(o403 as Arc<dyn Outbound>),
            &target,
            Duration::from_secs(5),
        )
        .await
        .expect_err("403 必须判死");
        assert!(err.to_string().contains("403"), "错误信息应含状态码: {err}");

        let o500 = Arc::new(HttpStatusOutbound {
            name: "o500".into(),
            response: "HTTP/1.1 500 Internal Server Error\r\n\r\n",
        });
        assert!(
            probe_target(
                &(o500 as Arc<dyn Outbound>),
                &target,
                Duration::from_secs(5)
            )
            .await
            .is_err(),
            "5xx 必须判死"
        );

        let ogarbage = Arc::new(HttpStatusOutbound {
            name: "ogarbage".into(),
            response: "NOT-HTTP-GARBAGE\r\n\r\n",
        });
        assert!(
            probe_target(
                &(ogarbage as Arc<dyn Outbound>),
                &target,
                Duration::from_secs(5)
            )
            .await
            .is_err(),
            "非 HTTP 响应必须判死"
        );
    }

    /// 回归（审计报告任务1）：健康检查任务必须有明确生命周期。
    /// 热替换语义 = 旧代任务 abort 后退出；不 abort 则任务持有 Arc<Group> 永久滞留。
    #[tokio::test]
    async fn health_task_lifecycle_on_swap() {
        let m1 = MockOutbound::new("a");
        let mut spec = GroupSpec::new("UT", GroupType::UrlTest, vec!["a".into()]);
        spec.test_url = Some("http://127.0.0.1:9/generate_204".into());
        spec.interval = 3600;
        spec.lazy = false;
        let g = Group::new(spec, vec![m1], None);

        let h = g.start_health_checks(0).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!h.is_finished(), "非 lazy 组的健康检查任务应保持运行");

        h.abort();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(h.is_finished(), "abort 后旧代健康检查任务应退出");
    }

    #[tokio::test]
    async fn selector_switch() {
        let m1 = MockOutbound::new("a");
        let m2 = MockOutbound::new("b");
        let g = Group::new(
            GroupSpec::new("SEL", GroupType::Select, vec!["a".into(), "b".into()]),
            vec![m1.clone(), m2.clone()],
            None,
        );
        assert_eq!(g.selected_name().as_ref(), "a");
        let _ = g.connect_stream(&sess(), &dst()).await.unwrap();
        assert_eq!(m1.connects.load(Ordering::Relaxed), 1);
        assert_eq!(m2.connects.load(Ordering::Relaxed), 0);
        assert!(g.set_selected("b"));
        let _ = g.connect_stream(&sess(), &dst()).await.unwrap();
        assert_eq!(m2.connects.load(Ordering::Relaxed), 1);
        assert!(!g.set_selected("不存在"));
    }

    #[tokio::test]
    async fn load_balance_round_robin() {
        let m1 = MockOutbound::new("a");
        let m2 = MockOutbound::new("b");
        let g = Group::new(
            GroupSpec::new("LB", GroupType::LoadBalance, vec!["a".into(), "b".into()]),
            vec![m1.clone(), m2.clone()],
            None,
        );
        for _ in 0..4 {
            let _ = g.connect_stream(&sess(), &dst()).await.unwrap();
        }
        assert_eq!(m1.connects.load(Ordering::Relaxed), 2);
        assert_eq!(m2.connects.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn fallback_selection_logic() {
        let m1 = MockOutbound::new("a");
        let m2 = MockOutbound::new("b");
        let g = Group::new(
            GroupSpec::new("FB", GroupType::Fallback, vec!["a".into(), "b".into()]),
            vec![m1.clone(), m2.clone()],
            None,
        );
        // 全部失败 → 保持 0
        g.apply_probe_results(&[None, None]);
        assert_eq!(g.selected_name().as_ref(), "a");
        // 首个恢复
        g.apply_probe_results(&[Some(100), None]);
        assert_eq!(g.selected_name().as_ref(), "a");
        // 首个挂掉
        g.apply_probe_results(&[None, Some(200)]);
        assert_eq!(g.selected_name().as_ref(), "b");
        // 首个恢复 → 回切
        g.apply_probe_results(&[Some(120), Some(180)]);
        assert_eq!(g.selected_name().as_ref(), "a");
    }

    #[tokio::test]
    async fn url_test_tolerance() {
        let m1 = MockOutbound::new("a");
        let m2 = MockOutbound::new("b");
        let mut spec = GroupSpec::new("UT", GroupType::UrlTest, vec!["a".into(), "b".into()]);
        spec.tolerance = 50;
        let g = Group::new(spec, vec![m1, m2], None);
        g.apply_probe_results(&[Some(100), Some(130)]);
        assert_eq!(g.selected_name().as_ref(), "a");
        // b 只快 10ms < tolerance 50：不切换
        g.apply_probe_results(&[Some(105), Some(95)]);
        assert_eq!(g.selected_name().as_ref(), "a");
        g.select_fastest_probe(|name| Some(if name == "a" { 105 } else { 95 }));
        assert_eq!(g.selected_name().as_ref(), "b");
        g.select_fastest_probe(|_| Some(0));
        assert_eq!(g.selected_name().as_ref(), "b");
        g.apply_probe_results(&[Some(80), None]);
        assert_eq!(g.selected_name().as_ref(), "a");
        // b 快 100ms > tolerance：切换
        g.apply_probe_results(&[Some(200), Some(90)]);
        assert_eq!(g.selected_name().as_ref(), "b");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn relay_chain() {
        let a = MockOutbound::new("a");
        let b = MockOutbound::new("b");
        let g = Group::new(
            GroupSpec::new("RL", GroupType::Relay, vec!["a".into(), "b".into()]),
            vec![a.clone(), b.clone()],
            None,
        );
        let _s = g.connect_stream(&sess(), &dst()).await.unwrap();
        assert_eq!(a.connects.load(Ordering::Relaxed), 1);
        assert_eq!(b.overs.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn group_fallback_behavior() {
        let fb_node = MockOutbound::with_udp("fb_node", true);
        let fb_outbound: Arc<dyn Outbound> = fb_node.clone();

        // 1. 空成员策略组配合 fallback
        let spec = GroupSpec {
            name: "EMPTY_GROUP".into(),
            ty: GroupType::Select,
            members: vec![],
            test_url: None,
            interval: 300,
            tolerance: 0,
            lazy: true,
            lb_strategy: LbStrategy::RoundRobin,
            filter: None,
            exclude_filter: None,
            fallback: Some("fb_node".into()),
            default: None,
        };
        let g = Group::new(spec, vec![], Some(fb_outbound));
        assert_eq!(g.selected_name().as_ref(), "fb_node");
        assert!(g.support_udp());

        let _stream = g.connect_stream(&sess(), &dst()).await.unwrap();
        assert_eq!(fb_node.connects.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_url_parse() {
        let (h, p, path) = parse_test_url("http://www.gstatic.com/generate_204").unwrap();
        assert_eq!(
            (h.as_str(), p, path.as_str()),
            ("www.gstatic.com", 80, "/generate_204")
        );
        let (h, p, path) = parse_test_url("https://example.com:8443/x?a=1").unwrap();
        assert_eq!(
            (h.as_str(), p, path.as_str()),
            ("example.com", 8443, "/x?a=1")
        );
    }

    /// Jump Consistent Hash 迁移率回归：成员 n → n-1 时，每个 key 仅以 ~1/n
    /// 概率迁移（旧取模方案全量洗牌）。采样 1 万 key，迁移率上界取 3/n。
    #[test]
    fn jump_hash_migration_is_one_over_n() {
        let keys: Vec<u64> = (0..10_000u64)
            .map(|i| i.wrapping_mul(0x9E3779B97F4A7C15))
            .collect();
        let old: Vec<usize> = keys.iter().map(|&k| jump_index(k, 10)).collect();
        let new: Vec<usize> = keys.iter().map(|&k| jump_index(k, 9)).collect();
        let migrated = old.iter().zip(&new).filter(|(a, b)| a != b).count();
        let rate = migrated as f64 / keys.len() as f64;
        assert!(
            rate <= 3.0 / 10.0,
            "迁移率 {rate:.3} 超过 1/n 上界 0.3，一致性哈希失效"
        );
        // 分布均匀性：各桶占比不得偏离均值一倍以上
        let mut buckets = [0usize; 10];
        for v in &old {
            buckets[*v] += 1;
        }
        let expect = keys.len() / 10;
        for (i, c) in buckets.iter().enumerate() {
            assert!(
                *c > expect / 2 && *c < expect * 3 / 2,
                "桶 {i} 分布失衡: {c} vs 均值 {expect}"
            );
        }
    }

    /// 同一 key 在成员不变时必须稳定映射（LB 会话粘性）
    #[test]
    fn jump_hash_is_stable() {
        let k = 0xDEADBEEF_CAFEBABE_u64;
        let a = jump_index(k, 7);
        for _ in 0..100 {
            assert_eq!(jump_index(k, 7), a);
        }
    }
}
