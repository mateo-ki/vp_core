use vp_app::App;
use vp_config::Format;
#[tokio::test]
async fn removed_proxy_provider_stops_fetching() {
    let dir = std::env::temp_dir().join(format!("vpcore_proxy_bg_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reads = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = listener.accept().await else {
                break;
            };
            let reads = reads.clone();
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
                    reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
    interval: 1
proxy-groups:
  - {{name: PROXY, type: select, use: [pp1]}}
rules: ['MATCH,PROXY']
rule-providers:
  p1:
    type: http
    behavior: domain
    url: http://{addr}/p1
    path: source-0000000000000000000000000000000000000000000000000000000000000000.rules
    interval: 1
"#
    );
    let app = App::start(&cfg, Format::Yaml, &dir, true)
        .await
        .unwrap();
    assert_eq!(app.background_tasks.rule_refresh_len(), 1);
    assert_eq!(app.background_tasks.live_proxy_refresh_len(), 1);

    app.reload_with_text("mixed-port: 0\nmode: rule\nrules: ['MATCH,DIRECT']\n")
        .await
        .unwrap();
    assert_eq!(app.background_tasks.live_proxy_refresh_len(), 0);
    let before = hits.load(std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(1400)).await;
    let after = hits.load(std::sync::atomic::Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(after, before, "removed proxy provider still requested");
}
