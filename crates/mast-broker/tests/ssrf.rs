use mast_broker::{EgressPolicy, canonicalize_request_path, is_blocked_ip, validate_outbound_url};
use mast_core::MastError;
use url::Url;

#[test]
fn canonical_path_is_safe_to_forward() {
    assert_eq!(
        canonicalize_request_path("//v1/./it%65ms//").unwrap(),
        "/v1/items/"
    );
    for path in [
        "/..",
        "/a/%2e%2e/b",
        "/a/%252e",
        "/a%2fb",
        "/a%5Cb",
        "/a\\b",
        "/a\0b",
        "/a%00b",
        "/a?b",
    ] {
        assert!(
            matches!(
                canonicalize_request_path(path),
                Err(MastError::Validation(_))
            ),
            "{path:?}"
        );
    }
}

#[tokio::test]
async fn private_networks_require_explicit_permission() {
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "::",
        "fe80::1",
    ] {
        assert!(is_blocked_ip(ip.parse().unwrap()), "{ip}");
    }
    let url = Url::parse("http://127.0.0.1:8000/").unwrap();
    assert!(
        validate_outbound_url(&url, &EgressPolicy::default())
            .await
            .is_err()
    );
    let policy = EgressPolicy {
        allow_cidrs: vec!["127.0.0.1/32".parse().unwrap()],
        allow_loopback: false,
    };
    assert_eq!(
        validate_outbound_url(&url, &policy).await.unwrap(),
        ["127.0.0.1:8000".parse().unwrap()]
    );
}
