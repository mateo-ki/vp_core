use std::sync::Arc;
use vp_app::App;
use vp_config::Format;

#[tokio::test]
async fn live_pool_and_default_outbound() {
    let dir = std::env::temp_dir().join(format!("vp_pool_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = "mixed-port: 0
dns: {enhanced-mode: fake-ip, fake-ip-range: 198.18.0.0/16}
proxy-groups:
  - {name: INNER, type: select, proxies: [DIRECT]}
  - {name: PROXY, type: select, proxies: [INNER]}
rules: ['MATCH,PROXY']";
    let app = App::start(cfg, Format::Yaml, &dir, true).await.unwrap();
    assert_eq!(
        app.router.current().effective_outbound_name().as_deref(),
        Some("DIRECT")
    );
    let pool = || app.dns_handle.snapshot().fake_ip.unwrap();
    let old = pool();
    let ip = old.allocate("example.test").unwrap();
    app.reload_with_text(cfg).await.unwrap();
    assert!(Arc::ptr_eq(&pool(), &old));
    assert_eq!(pool().reverse(ip.into()).as_deref(), Some("example.test"));
    app.reload_with_text(&cfg.replace("198.18.", "198.19."))
        .await
        .unwrap();
    assert!(!pool().contains(ip.into()));
    assert!(Arc::ptr_eq(
        &pool(),
        &vp_dns::get_global_fake_ip_pool().unwrap()
    ));
    app.reload_with_text("mixed-port: 0\nrules: ['MATCH,DIRECT']")
        .await
        .unwrap();
    assert!(app.dns_handle.snapshot().fake_ip.is_none());
    assert!(vp_dns::get_global_fake_ip_pool().is_none());
    // JSON 配置同样可热重载；非法配置必须整体拒绝且不影响现有状态
    app.reload_with_text(r#"{"mixed-port":0,"rules":["MATCH,DIRECT"]}"#)
        .await
        .unwrap();
    assert!(app.reload_with_text("invalid: [").await.is_err());
    assert!(app.dns_handle.snapshot().fake_ip.is_none());
    drop(app);
    let _ = std::fs::remove_dir_all(dir);
}
