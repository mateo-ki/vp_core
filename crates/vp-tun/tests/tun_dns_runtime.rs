use std::sync::Arc;
use vp_dns::{FakeIpPool, Resolver, wire};
#[tokio::test]
async fn live_hosts_reaches_tun() {
    let r = Arc::new(
        Resolver::new(vec![]).with_hosts(
            [(
                "review.test".to_owned(),
                vec!["192.0.2.11".parse().unwrap()],
            )]
            .into(),
        ),
    );
    assert!(r.lookup_hosts("review.test", false).is_some());
    let p = Arc::new(FakeIpPool::new("198.18.0.0/16").unwrap());
    let q = wire::build_query(1, "review.test", wire::QType::A);
    let reply = vp_tun::build_dns_reply(&q, &p, &r, &[], false, false).await;
    assert_eq!(reply[3] & 15, 0, "TUN should answer a local hosts record");
    assert_eq!(
        reply,
        wire::build_a_response(&q, "192.0.2.11".parse().unwrap())
    );
    let fake = vp_tun::build_dns_reply(&q, &p, &r, &[], false, true).await;
    assert_eq!(fake, reply, "hosts must take precedence over fake-ip");
    let q6 = wire::build_query(2, "review.test", wire::QType::Aaaa);
    let empty = vp_tun::build_dns_reply(&q6, &p, &r, &[], true, true).await;
    assert_eq!(empty, wire::build_empty_response(&q6));
}
#[tokio::test]
async fn repeated_tun_a_queries_with_cache_enabled() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let r = Arc::new(
        Resolver::new(vec![udp.local_addr().unwrap().to_string()]).with_cache_enabled(true),
    );
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    let server = tokio::spawn(async move {
        let mut buf = [0; 1500];
        while let Ok((n, addr)) = udp.recv_from(&mut buf).await {
            c.fetch_add(1, Ordering::Relaxed);
            udp.send_to(
                &wire::build_a_response(&buf[..n], "192.0.2.22".parse().unwrap()),
                addr,
            )
            .await
            .unwrap();
        }
    });
    let p = Arc::new(FakeIpPool::new("198.18.0.0/16").unwrap());
    for i in 1..=2 {
        let q = wire::build_query(i, "review.test", wire::QType::A);
        let reply = vp_tun::build_dns_reply(&q, &p, &r, &[], false, false).await;
        assert_eq!(reply[3] & 15, 0);
    }
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "number of upstream requests"
    );
    r.flush_cache();
    let q = wire::build_query(3, "review.test", wire::QType::A);
    let _ = vp_tun::build_dns_reply(&q, &p, &r, &[], false, false).await;
    assert_eq!(count.load(Ordering::Relaxed), 2);
    let off = Arc::new(
        Resolver::new(vec![r.first_udp_server().unwrap().to_string()]).with_cache_enabled(false),
    );
    for _ in 0..2 {
        let _ = vp_tun::build_dns_reply(&q, &p, &off, &[], false, false).await;
    }
    assert_eq!(count.load(Ordering::Relaxed), 4);
    server.abort();
}

#[tokio::test]
async fn doh_only_non_address_query_returns_empty_noerror_not_servfail() {
    let r = Arc::new(Resolver::new(vec!["https://doh.pub/dns-query".into()]));
    assert!(r.first_udp_server().is_none());
    let p = Arc::new(FakeIpPool::new("198.18.0.0/16").unwrap());
    let q_https = wire::build_query(0x6565, "example.com", wire::QType::Https);
    let reply = vp_tun::build_dns_reply(&q_https, &p, &r, &[], false, false).await;
    let msg = wire::parse_response(&reply).expect("valid dns response");
    assert_eq!(
        msg.rcode, 0,
        "纯 DoH 下关闭 Fake-IP 的 Type 65 应返回 NOERROR 空应答而非 SERVFAIL"
    );
    assert!(msg.answers.is_empty());
}
