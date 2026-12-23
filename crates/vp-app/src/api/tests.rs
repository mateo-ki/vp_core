use super::*;
use crate::App;

#[tokio::test]
async fn controller_api_works() {
    async fn free_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }
    let mixed_port = free_port().await;
    let ctl_port = free_port().await;
    let ctl_addr = format!("127.0.0.1:{ctl_port}");

    let cfg = format!(
        r#"
mixed-port: {mixed_port}
external-controller: {ctl_addr}
secret: "s3cret"
proxies: []
proxy-groups:
  - name: PROXY
    type: select
    proxies: [DIRECT]
  - name: "G/1"
    type: select
    proxies: [DIRECT]
rules: ['MATCH,PROXY']
"#
    );
    let app = App::start(&cfg, vp_config::Format::Yaml, &std::env::temp_dir(), true)
        .await
        .unwrap();

    // 无鉴权 → 401
    let resp = http_get(&ctl_addr, "/version", None).await;
    assert_eq!(resp.0, 401);

    // 带鉴权
    let resp = http_get(&ctl_addr, "/version", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("version"));

    // proxies
    let resp = http_get(&ctl_addr, "/proxies", Some("s3cret")).await;
    assert!(resp.1.contains("PROXY"));

    // providers/proxies 与 providers/rules
    let resp = http_get(&ctl_addr, "/providers/proxies", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("providers"));

    let resp = http_get(&ctl_addr, "/providers/rules", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("providers"));

    // 单节点详情查询 /proxies/DIRECT 与 ?token= 鉴权
    let resp = http_get(&ctl_addr, "/proxies/DIRECT?token=s3cret", None).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("DIRECT"));

    // /memory 与 /logs
    let resp = http_get(&ctl_addr, "/memory", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("inuse"));

    let resp = http_get(&ctl_addr, "/logs", Some("s3cret")).await;
    assert_eq!(resp.0, 200);

    // dns/flush
    let resp = http_put_raw(&ctl_addr, "/dns/flush", Some("s3cret"), "").await;
    assert_eq!(resp.0, 200);

    // rules
    let resp = http_get(&ctl_addr, "/rules", Some("s3cret")).await;
    assert!(resp.1.contains("MATCH"));

    // connections
    let resp = http_get(&ctl_addr, "/connections", Some("s3cret")).await;
    assert!(resp.1.contains("connections"));

    // 热重载（PUT /configs）
    let resp = http_put_raw(&ctl_addr, "/configs?force=true", Some("s3cret"), "").await;
    assert_eq!(resp.0, 204, "热重载应 204: {resp:?}");

    // 批量断连（DELETE /connections，无连接也返回 204）
    let resp = http_del(&ctl_addr, "/connections", Some("s3cret")).await;
    assert_eq!(resp.0, 204);

    // 切换 selector（DIRECT→DIRECT 幂等）
    let resp = http_put(
        &ctl_addr,
        "/proxies/PROXY",
        Some("s3cret"),
        r#"{"name":"DIRECT"}"#,
    )
    .await;
    assert!(resp.0 == 204, "{resp:?}");

    // 验证 URL 编码策略组名访问（例如 %50%52%4F%58%59 即 PROXY）
    let resp = http_get(&ctl_addr, "/proxies/%50%52%4F%58%59", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("PROXY"));

    // 验证 /proxies/NON_EXISTENT/delay 404
    let resp = http_get(&ctl_addr, "/proxies/NON_EXISTENT/delay", Some("s3cret")).await;
    assert_eq!(resp.0, 404);

    // 验证 /group/PROXY/delay
    let resp = http_get(&ctl_addr, "/group/PROXY/delay?timeout=200", Some("s3cret")).await;
    assert_eq!(resp.0, 200);

    // 验证 POST /proxies/delay 批量测速
    let resp = http_post(
        &ctl_addr,
        "/proxies/delay?timeout=200",
        Some("s3cret"),
        r#"{"names":["PROXY"]}"#,
    )
    .await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("results"));

    // 组名包含斜杠时，%2F 必须保持在单个路径段内
    let resp = http_get(&ctl_addr, "/proxies/G%2F1", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("G/1"));

    // GET /configs 初始模式应为 rule
    let resp = http_get(&ctl_addr, "/configs", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("\"mode\":\"rule\"") || resp.1.contains("\"mode\": \"rule\""));

    // 验证订阅端点 /sub (通用订阅与 Clash 订阅)
    let resp = http_get(&ctl_addr, "/sub?token=s3cret", None).await;
    assert_eq!(resp.0, 200);

    let resp_clash = http_get(&ctl_addr, "/sub?token=s3cret&format=clash", None).await;
    assert_eq!(resp_clash.0, 200);
    assert!(resp_clash.1.contains("proxies:"));

    // 验证 /routes/explain 诊断追踪 API
    let resp_explain = http_get(
        &ctl_addr,
        "/routes/explain?url=https://github.com",
        Some("s3cret"),
    )
    .await;
    assert_eq!(resp_explain.0, 200);
    assert!(resp_explain.1.contains("github.com"));
    assert!(resp_explain.1.contains("decision_chain"));

    // PATCH /configs 免停热切至 global
    let resp = http_patch(
        &ctl_addr,
        "/configs",
        Some("s3cret"),
        r#"{"mode":"global"}"#,
    )
    .await;
    assert_eq!(resp.0, 204, "PATCH 模式热切应返回 204: {resp:?}");

    // 验证热切后模式变更为 global
    let resp = http_get(&ctl_addr, "/configs", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("\"mode\":\"global\"") || resp.1.contains("\"mode\": \"global\""));

    // PATCH /configs 免停热切至 direct
    let resp = http_patch(
        &ctl_addr,
        "/configs",
        Some("s3cret"),
        r#"{"mode":"direct"}"#,
    )
    .await;
    assert_eq!(resp.0, 204);

    let resp = http_get(&ctl_addr, "/configs", Some("s3cret")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("\"mode\":\"direct\"") || resp.1.contains("\"mode\": \"direct\""));

    let _ = app;
}

#[test]
fn test_url_decode_percent_utf8() {
    assert_eq!(
        url_decode("%E7%BE%8E%E5%9B%BD%E8%8A%82%E7%82%B9"),
        "美国节点"
    );
    assert_eq!(url_decode("%E6%B5%8B%E8%AF%95+name"), "测试 name");
    assert_eq!(url_decode("PROXY"), "PROXY");
}

async fn http_patch(addr: &str, path: &str, secret: Option<&str>, body: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = secret
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "PATCH {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    parse_http(&buf)
}

async fn http_put_raw(addr: &str, path: &str, secret: Option<&str>, body: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = secret
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    parse_http(&buf)
}

async fn http_del(addr: &str, path: &str, secret: Option<&str>) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = secret
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!("DELETE {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    parse_http(&buf)
}

async fn http_get(addr: &str, path: &str, secret: Option<&str>) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = secret
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    parse_http(&buf)
}

async fn http_put(addr: &str, path: &str, secret: Option<&str>, body: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = secret
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "PUT {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    parse_http(&buf)
}

async fn http_post(addr: &str, path: &str, secret: Option<&str>, body: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let auth = secret
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    parse_http(&buf)
}

#[tokio::test]
async fn test_user_management_and_metrics_api() {
    async fn free_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }
    let ctl_port = free_port().await;
    let ctl_addr = format!("127.0.0.1:{ctl_port}");

    let cfg = format!(
        r#"
external-controller: {ctl_addr}
secret: "test_sec"
proxies: []
rules: ['MATCH,DIRECT']
"#
    );
    let app = App::start(&cfg, vp_config::Format::Yaml, &std::env::temp_dir(), true)
        .await
        .unwrap();

    // 1. 测试 Prometheus 指标导出
    let resp = http_get(&ctl_addr, "/metrics", Some("test_sec")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("vpcore_build_info"));
    assert!(resp.1.contains("vpcore_traffic_upload_bytes_total"));
    assert!(resp.1.contains("vpcore_bufpool_active_buffers"));

    // 2. 初始用户列表为空
    let resp = http_get(&ctl_addr, "/api/v1/users", Some("test_sec")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains(r#""users":[]"#) || resp.1.contains(r#""users": []"#));

    // 3. 动态添加用户
    let new_user_json = r#"{
        "name": "alice_api",
        "secret": "my_secret_key",
        "quota_bytes": 5000000000,
        "rate_limit_up": 1048576,
        "rate_limit_down": 2097152
    }"#;
    let resp = http_post(&ctl_addr, "/api/v1/users", Some("test_sec"), new_user_json).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("alice_api"));

    // 4. 获取用户列表
    let resp = http_get(&ctl_addr, "/api/v1/users", Some("test_sec")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("alice_api"));

    // 5. 获取单个用户
    let resp = http_get(&ctl_addr, "/api/v1/users/alice_api", Some("test_sec")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("alice_api"));

    // 6. 指标中包含了 alice_api
    let resp = http_get(&ctl_addr, "/metrics", Some("test_sec")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains(r#"user="alice_api""#));

    // 7. 重置流量
    let resp = http_post(
        &ctl_addr,
        "/api/v1/users/alice_api/reset",
        Some("test_sec"),
        "",
    )
    .await;
    assert_eq!(resp.0, 200);

    // 8. 删除用户
    let resp = http_del(&ctl_addr, "/api/v1/users/alice_api", Some("test_sec")).await;
    assert_eq!(resp.0, 200);
    assert!(resp.1.contains("removed"));

    // 9. 再次查询为 404
    let resp = http_get(&ctl_addr, "/api/v1/users/alice_api", Some("test_sec")).await;
    assert_eq!(resp.0, 404);

    let _ = app;
}

#[tokio::test]
async fn put_configs_hot_reloads_dns_hosts_and_reports_restart_fields() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn free_port() -> u16 {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }
    async fn query_dns_a(dns_addr: std::net::SocketAddr, domain: &str) -> std::net::Ipv4Addr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let q = vp_dns::wire::build_query(0x1234, domain, vp_dns::wire::QType::A);
        sock.send_to(&q, dns_addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("DNS 查询超时")
                .unwrap();
        let msg = vp_dns::wire::parse_response(&buf[..n]).unwrap();
        let ips = vp_dns::wire::extract_ips(&msg, vp_dns::wire::TYPE_A);
        match ips[0].0 {
            std::net::IpAddr::V4(v4) => v4,
            _ => panic!("expected IPv4"),
        }
    }

    let ctl_port = free_port().await;
    let ctl_addr = format!("127.0.0.1:{ctl_port}");
    let dir = std::env::temp_dir().join(format!("vpcore_reload_dns_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("config.yaml");

    let cfg_v1 = format!(
        r#"
mixed-port: 0
external-controller: {ctl_addr}
bind-address: 127.0.0.1
dns:
  enable: true
  listen: 127.0.0.1:0
  enhanced-mode: redir-host
  nameserver:
    - 127.0.0.1:9
hosts:
  floway-audit.invalid: 203.0.113.10
rules:
  - MATCH,DIRECT
"#
    );
    std::fs::write(&cfg_path, &cfg_v1).unwrap();
    let app = App::start(&cfg_v1, vp_config::Format::Yaml, &dir, true)
        .await
        .unwrap();
    let dns_port = app
        .listen_ports
        .iter()
        .find(|(k, _)| k == "dns")
        .map(|(_, p)| *p)
        .expect("dns listen port");
    let dns_addr: std::net::SocketAddr = format!("127.0.0.1:{dns_port}").parse().unwrap();

    // 1. 初始 hosts 解析
    assert_eq!(
        query_dns_a(dns_addr, "floway-audit.invalid").await,
        "203.0.113.10".parse::<std::net::Ipv4Addr>().unwrap()
    );

    // 2. 更新 hosts 后经 PUT /configs?path=... 热重载，无需重启即返回新 IP 且无需重启标记
    let cfg_v2 = cfg_v1.replace("203.0.113.10", "203.0.113.20");
    std::fs::write(&cfg_path, &cfg_v2).unwrap();
    let path_q = format!(
        "/configs?path={}",
        cfg_path.to_string_lossy().replace('\\', "/")
    );
    let resp = http_put_raw(&ctl_addr, &path_q, None, "").await;
    assert_eq!(resp.0, 204);

    assert_eq!(
        query_dns_a(dns_addr, "floway-audit.invalid").await,
        "203.0.113.20".parse::<std::net::Ipv4Addr>().unwrap()
    );
    let cfg_get = http_get(&ctl_addr, "/configs", None).await;
    assert_eq!(cfg_get.0, 200);
    assert!(cfg_get.1.contains("\"restart_required\":false"));

    // 3. 变更不可热重载字段 dns.listen：PUT /configs 返回 204 并带 X-VP-Restart-Required 头，GET /configs 暴露字段
    let cfg_v3 = cfg_v2.replace("listen: 127.0.0.1:0", "listen: 127.0.0.1:15354");
    std::fs::write(&cfg_path, &cfg_v3).unwrap();
    let mut s = tokio::net::TcpStream::connect(&ctl_addr).await.unwrap();
    let req = format!(
        "PUT {path_q} HTTP/1.1\r\nHost: {ctl_addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let raw_str = String::from_utf8_lossy(&raw);
    assert!(raw_str.starts_with("HTTP/1.1 204"));
    assert!(raw_str.contains("X-VP-Restart-Required: true"));
    assert!(raw_str.contains("X-VP-Restart-Fields: dns.listen"));

    let cfg_get2 = http_get(&ctl_addr, "/configs", None).await;
    assert_eq!(cfg_get2.0, 200);
    assert!(cfg_get2.1.contains("\"restart_required\":true"));
    assert!(cfg_get2.1.contains("dns.listen"));

    let _ = std::fs::remove_dir_all(&dir);
    let _ = app;
}

/// /configs 的健康字段：宿主按需读一次就能判断"内核在跑但数据面不转发"，
/// 不用持续探测，也不会因为单个测试网址不通就判定 VPN 失效。
#[tokio::test]
async fn configs_exposes_lightweight_health_fields() {
    let ctl_port = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let ctl_addr = format!("127.0.0.1:{ctl_port}");
    let dir = std::env::temp_dir().join(format!("vpcore_health_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg = format!(
        r#"
mixed-port: 0
external-controller: {ctl_addr}
bind-address: 127.0.0.1
proxies:
  - {{name: NodeA, type: trojan, server: 127.0.0.1, port: 1, password: pass}}
proxy-groups:
  - {{name: PROXY, type: select, proxies: [NodeA]}}
rules:
  - MATCH,PROXY
"#
    );
    let app = App::start(&cfg, vp_config::Format::Yaml, &dir, true)
        .await
        .unwrap();

    let (status, body) = http_get(&ctl_addr, "/configs", None).await;
    assert_eq!(status, 200);
    // 还没转发过任何字节：last_forward_ms 是 0、idle_seconds 是 null，而不是假装有流量
    assert!(body.contains("\"last_forward_ms\":0"), "body={body}");
    assert!(body.contains("\"idle_seconds\":null"), "body={body}");
    assert!(body.contains("\"active_connections\":0"), "body={body}");
    // 出口节点跟着当前模式走，不用宿主自己去猜哪个组算主组
    assert!(body.contains("\"exit_outbound\":\"NodeA\""), "body={body}");

    // 记一笔转发后字段立刻反映"最近还在动"
    app.stats.add_up(128);
    let (_, body) = http_get(&ctl_addr, "/configs", None).await;
    assert!(!body.contains("\"last_forward_ms\":0"), "body={body}");
    assert!(body.contains("\"idle_seconds\":0"), "body={body}");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = app;
}

/// 热重载换代后台刷新任务：旧一代必须被停掉，否则拿着旧规则继续跑，
/// 还会把旧规则 swap 进刚换上的新 Router。
#[tokio::test]
async fn reload_replaces_rule_refresh_generation() {
    let dir = std::env::temp_dir().join(format!("vpcore_bg_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg = r#"
mixed-port: 0
proxies: []
rules: ['MATCH,DIRECT']
"#;
    let app = App::start(cfg, vp_config::Format::Yaml, &dir, true)
        .await
        .unwrap();
    assert!(
        app.background_tasks.is_empty(),
        "没有 rule-provider 时不该有刷新任务"
    );

    // 加一个带 url 的 rule-provider（interval > 0 才会起定时任务）。
    // 起一个本地服务器，否则加载阶段就会因为拉不到内容而整体失败。
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                let mut lines = BufReader::new(&mut client).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    if line.is_empty() {
                        break;
                    }
                }
                let body = "payload:\n  - '+.example.com'\n";
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = client.write_all(reply.as_bytes()).await;
            });
        }
    });
    let with_provider = format!(
        r#"
mixed-port: 0
proxies: []
rules: ['MATCH,DIRECT']
rule-providers:
  p1:
    type: http
    behavior: domain
    url: http://{addr}/p1
    path: source-0000000000000000000000000000000000000000000000000000000000000000.rules
    interval: 3600
"#
    );
    app.reload_with_text(&with_provider)
        .await
        .expect("热重载失败会保留旧配置，这里应当成功");
    let first_gen = app.background_tasks.len();
    assert_eq!(first_gen, 1, "新生成了 1 个 rule-provider 刷新任务");

    // 再次热重载：旧的一代被 abort，新的一代补上，数量不能累加
    app.reload_with_text(&with_provider).await.unwrap();
    assert_eq!(
        app.background_tasks.len(),
        1,
        "重载后旧任务必须换代，不能越积越多"
    );

    // 新配置里没有 rule-provider：旧任务全部停掉，不再有后台刷新
    app.reload_with_text(cfg).await.unwrap();
    assert_eq!(app.background_tasks.len(), 0);

    let _ = std::fs::remove_dir_all(&dir);
    let _ = app;
}

/// proxy-provider 的定时刷新任务不随热重载换代：它只持有 App 弱引用，
/// 靠 `app.reload()` 应用新节点。热重载时把它一起 abort 掉的话，
/// 带 proxy-providers 的订阅第一次热重载后就再也不自动更新节点列表了。
#[tokio::test]
async fn reload_keeps_proxy_provider_refresh_alive() {
    let dir = std::env::temp_dir().join(format!("vpcore_proxy_bg_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                let mut first = String::new();
                {
                    let mut lines = BufReader::new(&mut client).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if line.is_empty() {
                            break;
                        }
                        if first.is_empty() {
                            first = line;
                        }
                    }
                }
                // 同一个本地服务器按路径分别给 rule-provider 与 proxy-provider 供内容
                let body = if first.contains("/pp1") {
                    "proxies:\n  - {name: NodeA, type: socks5, server: 127.0.0.1, port: 1080}\n"
                } else {
                    "payload:\n  - '+.example.com'\n"
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = client.write_all(reply.as_bytes()).await;
            });
        }
    });
    let cfg = format!(
        r#"
mixed-port: 0
proxies: []
proxy-providers:
  pp1:
    type: http
    url: http://{addr}/pp1
    path: pp1.yaml
    interval: 3600
proxy-groups:
  - {{name: PROXY, type: select, use: [pp1]}}
rules: ['MATCH,PROXY']
rule-providers:
  p1:
    type: http
    behavior: domain
    url: http://{addr}/p1
    path: source-0000000000000000000000000000000000000000000000000000000000000000.rules
    interval: 3600
"#
    );
    let app = App::start(&cfg, vp_config::Format::Yaml, &dir, true)
        .await
        .unwrap();
    assert_eq!(app.background_tasks.rule_refresh_len(), 1);
    assert_eq!(app.background_tasks.live_proxy_refresh_len(), 1);

    // 热重载换掉 rule-provider 那一代，proxy-provider 的刷新任务必须还在跑
    app.reload_with_text(&cfg).await.unwrap();
    assert_eq!(app.background_tasks.rule_refresh_len(), 1);
    assert_eq!(
        app.background_tasks.live_proxy_refresh_len(),
        1,
        "热重载不能把 proxy-provider 的定时刷新任务一起停掉"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = app;
}

#[tokio::test]
async fn configs_put_ephemeral_staging_preserves_main_path_and_supports_payload() {
    let dir = std::env::temp_dir().join(format!("vpcore_staging_put_{}", vp_common::now_millis()));
    let _ = std::fs::create_dir_all(&dir);
    let main_cfg_path = dir.join("config.yaml");
    let ctl_port = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let initial = format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:{ctl_port}\nproxies: []\nrules: ['MATCH,DIRECT']\n"
    );
    std::fs::write(&main_cfg_path, &initial).unwrap();

    let app = App::start_from_file(&main_cfg_path, true).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let staged_path = dir.join(format!(".switch-{}.yaml", vp_common::now_millis()));
    let updated = format!(
        "mixed-port: 0\nexternal-controller: 127.0.0.1:{ctl_port}\nproxies: []\nrules: ['DOMAIN,reloaded.example,REJECT','MATCH,DIRECT']\n"
    );
    std::fs::write(&staged_path, &updated).unwrap();

    let body = serde_json::json!({
        "path": staged_path.to_string_lossy(),
        "payload": updated,
    })
    .to_string();
    let req = format!(
        "PUT /configs?force=true HTTP/1.1\r\nHost: 127.0.0.1:{ctl_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", ctl_port))
        .await
        .unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    sock.read_to_end(&mut resp).await.unwrap();
    let (status, _) = parse_http(&resp);
    assert_eq!(status, 204);

    // 模拟宿主将 .switch-*.yaml 原子重命名为 config.yaml
    let _ = std::fs::remove_file(&staged_path);
    std::fs::write(&main_cfg_path, &updated).unwrap();

    let persisted = app
        .config_meta
        .read()
        .unwrap()
        .as_ref()
        .unwrap()
        .path
        .clone();
    assert_eq!(persisted, Some(main_cfg_path.clone()));

    // 文件监听器随后的 app.reload() 必须能继续读取 config.yaml 而不是已删除的 .switch-*
    app.reload().await.expect("后续 reload 应成功读取主配置");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = app;
}

fn parse_http(buf: &[u8]) -> (u16, String) {
    let text = String::from_utf8_lossy(buf);
    let status: u16 = text
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}
