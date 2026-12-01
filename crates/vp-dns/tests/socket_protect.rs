use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use vp_dns::{connect_tcp_bound, create_udp_socket, set_socket_protect_handler};

#[tokio::test]
async fn socket_protect_hook_invoked_and_fails_closed() {
    struct ResetGuard;
    impl Drop for ResetGuard {
        fn drop(&mut self) {
            set_socket_protect_handler(None);
        }
    }
    let _guard = ResetGuard;

    let calls = Arc::new(AtomicUsize::new(0));
    let c1 = calls.clone();
    set_socket_protect_handler(Some(Arc::new(move |_fd| {
        c1.fetch_add(1, Ordering::SeqCst);
        false
    })));

    let udp_err = create_udp_socket("0.0.0.0:0".parse().unwrap()).unwrap_err();
    assert_eq!(udp_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let tcp_err = connect_tcp_bound("192.0.2.1:80".parse().unwrap())
        .await
        .unwrap_err();
    assert_eq!(tcp_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let c2 = calls.clone();
    set_socket_protect_handler(Some(Arc::new(move |_fd| {
        c2.fetch_add(1, Ordering::SeqCst);
        true
    })));
    let udp_ok = create_udp_socket("0.0.0.0:0".parse().unwrap());
    assert!(udp_ok.is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}
