use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use vp_app::{App, rule_startup_metric};

#[tokio::test]
async fn three_sources_load_concurrently_and_reconnect_offline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = std::env::temp_dir().join(format!("vp-start-{}-{}", std::process::id(), addr.port()));
    std::fs::create_dir(&dir).unwrap();
    let mut cfg =
        String::from("mixed-port: 7890\nproxies: []\nrules: ['MATCH,DIRECT']\nrule-providers:\n");
    for n in 1..=3 {
        cfg.push_str(&format!(
            "  p{n}:\n    type: http\n    behavior: domain\n    url: http://{addr}/{n}\n    path: source-{n:064x}.rules\n"
        ));
    }
    // No provider receives a response until all three requests are in flight.
    let server = async move {
        let mut clients = Vec::new();
        for _ in 0..3 {
            let (mut client, _) = listener.accept().await.unwrap();
            let mut lines = BufReader::new(&mut client).lines();
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.is_empty() {
                    break;
                }
            }
            clients.push(client);
        }
        let body = "payload:\n  - 'example.com'\n";
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        for mut client in clients {
            client.write_all(reply.as_bytes()).await.unwrap();
        }
    };
    let cold = App::start(&cfg, vp_config::Format::Yaml, &dir, false);
    let (_, app) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(server, cold)
    })
    .await
    .expect("providers must not block one another");
    drop(app.unwrap());
    println!(
        "cold: {}ms hits={} fetches={}",
        rule_startup_metric(0),
        rule_startup_metric(1),
        rule_startup_metric(2)
    );
    assert_eq!((rule_startup_metric(1), rule_startup_metric(2)), (0, 3));

    // The listener is gone. Startup must read all three files without dialing.
    drop(
        App::start(&cfg, vp_config::Format::Yaml, &dir, false)
            .await
            .unwrap(),
    );
    println!(
        "warm: {}ms hits={} fetches={}",
        rule_startup_metric(0),
        rule_startup_metric(1),
        rule_startup_metric(2)
    );
    assert_eq!((rule_startup_metric(1), rule_startup_metric(2)), (3, 0));
    std::fs::remove_dir_all(dir).unwrap();
}
