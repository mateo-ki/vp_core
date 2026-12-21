use vp_app::App;
use vp_config::Format;

#[tokio::test]
async fn test_fake_ip_auto_reverse_and_hosts_e2e() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let temp_dir = std::env::temp_dir().join("vp_test_fakeip_hosts");
    let _ = tokio::fs::create_dir_all(&temp_dir).await;

    // 启动一个非 Web 端口的本地 TCP echo 服务器（模拟透明网关下访问非 80/443 服务）
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut buf = [0u8; 32];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let cfg = r#"
mixed-port: 0
mode: rule
hosts:
  "my-service.internal": "127.0.0.1"
dns:
  enable: true
  listen: 127.0.0.1:0
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.0/16
  nameserver:
    - 127.0.0.1:53535
proxies: []
rules:
  - DOMAIN,my-service.internal,DIRECT
  - MATCH,REJECT
"#;
    let app = App::start(cfg, Format::Yaml, &temp_dir, true)
        .await
        .unwrap();
    let mixed_port = app
        .listen_ports
        .iter()
        .find(|(t, _)| t == "mixed")
        .unwrap()
        .1;

    // 从全局 Fake-IP 池为 "my-service.internal" 分配一个 Fake-IP (198.18.x.x)，
    // 并在 hosts 中验证静态解析，同时验证入站拿到 Fake-IP 时自动反查出真实域名命中规则
    let pool = vp_dns::get_global_fake_ip_pool().expect("应当初始化全局 Fake-IP 池");
    let fake_ip = pool.allocate("my-service.internal").unwrap();
    assert_eq!(fake_ip.octets()[0], 198);
    assert_eq!(fake_ip.octets()[1], 18);

    // 客户端通过 mixed (SOCKS5) 直接向 Fake-IP (198.18.x.x:echo_port) 发起连接：
    // 若无入站 Fake-IP 自动反查，目标将保持为 198.18.x.x 从而落入 MATCH,REJECT 失败；
    // 有自动反查后，198.18.x.x 还原为 my-service.internal -> 命中 DOMAIN,my-service.internal,DIRECT -> 经 hosts 解析到 127.0.0.1:echo_port！
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
        .await
        .unwrap();
    c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    c.read_exact(&mut greeting).await.unwrap();

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&fake_ip.octets());
    req.extend_from_slice(&echo_port.to_be_bytes());
    c.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00, "Fake-IP 入站反查与 hosts 解析应当成功连通");

    c.write_all(b"fakeip-ok").await.unwrap();
    let mut got = [0u8; 9];
    c.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"fakeip-ok");

    let _ = tokio::fs::remove_dir_all(&temp_dir).await;
}
