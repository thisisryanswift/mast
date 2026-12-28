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

#[test]
fn ipv4_embedded_in_ipv6_is_blocked_even_when_its_prefix_is_allowed() {
    for (prefix, address) in [
        ("::ffff:0:0/96", "::ffff:169.254.169.254"),
        ("::ffff:0:0:0/96", "::ffff:0:169.254.169.254"),
        ("::/96", "::169.254.169.254"),
        ("64:ff9b::/96", "64:ff9b::169.254.169.254"),
        ("64:ff9b:1::/48", "64:ff9b:1::169.254.169.254"),
    ] {
        let ip = address.parse().unwrap();
        assert!(is_blocked_ip(ip), "{address}");
        let policy = EgressPolicy {
            allow_cidrs: vec![prefix.parse().unwrap()],
            allow_loopback: true,
        };
        assert!(policy.is_blocked_ip(ip), "{address}");
    }
    for address in [
        "2002:7f00:1::",
        "2001:0:7f00:1::",
        "2001:db8::1",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        "3fff::1",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "198.51.100.1",
        "203.0.113.1",
        "168.63.129.16",
    ] {
        assert!(is_blocked_ip(address.parse().unwrap()), "{address}");
    }
}
