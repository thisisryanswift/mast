use std::net::Ipv6Addr;

use mast_core::MastError;
use mast_egress::{
    EgressPolicy, check_url_literal, embedded_ipv4, is_blocked_ip, validate_outbound_url,
};
use url::Url;

fn policy(cidrs: &[&str], allow_loopback: bool) -> EgressPolicy {
    EgressPolicy::parse(cidrs, allow_loopback).unwrap()
}

fn blocked(policy: &EgressPolicy, ip: &str) -> bool {
    policy.is_blocked_ip(ip.parse().unwrap())
}

#[test]
fn special_use_ipv4_is_blocked_and_its_neighbors_are_not() {
    for (inside, outside) in [
        (["0.0.0.0", "0.255.255.255"], ["1.0.0.0", "1.1.1.1"]),
        (
            ["10.0.0.0", "10.255.255.255"],
            ["9.255.255.255", "11.0.0.0"],
        ),
        (
            ["100.64.0.0", "100.127.255.255"],
            ["100.63.255.255", "100.128.0.0"],
        ),
        (
            ["127.0.0.1", "127.255.255.255"],
            ["126.255.255.255", "128.0.0.0"],
        ),
        (
            ["169.254.0.0", "169.254.169.254"],
            ["169.253.255.255", "169.255.0.0"],
        ),
        (
            ["172.16.0.0", "172.31.255.255"],
            ["172.15.255.255", "172.32.0.0"],
        ),
        (
            ["192.0.0.0", "192.0.0.255"],
            ["191.255.255.255", "192.0.1.0"],
        ),
        (["192.0.2.0", "192.0.2.255"], ["192.0.1.255", "192.0.3.0"]),
        (
            ["192.88.99.0", "192.88.99.255"],
            ["192.88.98.255", "192.88.100.0"],
        ),
        (
            ["192.168.0.0", "192.168.255.255"],
            ["192.167.255.255", "192.169.0.0"],
        ),
        (
            ["198.18.0.0", "198.19.255.255"],
            ["198.17.255.255", "198.20.0.0"],
        ),
        (
            ["198.51.100.0", "198.51.100.255"],
            ["198.51.99.255", "198.51.101.0"],
        ),
        (
            ["203.0.113.0", "203.0.113.255"],
            ["203.0.112.255", "203.0.114.0"],
        ),
        (
            ["168.63.129.16", "168.63.129.16"],
            ["168.63.129.15", "168.63.129.17"],
        ),
        (
            ["224.0.0.1", "255.255.255.255"],
            ["223.255.255.255", "8.8.8.8"],
        ),
    ] {
        for ip in inside {
            assert!(is_blocked_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in outside {
            assert!(!is_blocked_ip(ip.parse().unwrap()), "{ip}");
        }
    }
}

#[test]
fn only_ordinary_global_unicast_ipv6_is_public() {
    for ip in [
        "::",
        "::1",
        "::8.8.8.8",
        "::ffff:8.8.8.8",
        "::ffff:127.0.0.1",
        "::ffff:0:8.8.8.8",
        "64:ff9b::8.8.8.8",
        "64:ff9b:1::8.8.8.8",
        "100::1",
        "1fff:ffff::1",
        "2001::1",
        "2001:0:ffff::1",
        "2001:2::1",
        "2001:2:0:ffff::1",
        "2001:10::1",
        "2001:1f:ffff::1",
        "2001:20::1",
        "2001:2f:ffff::1",
        "2001:db8::1",
        "2001:db8:ffff::1",
        "2002:0808:0808::1",
        "3fff::1",
        "3fff:fff:ffff::1",
        "4000::1",
        "5f00::1",
        "fc00::1",
        "fdff::1",
        "fe80::1",
        "ff02::1",
    ] {
        assert!(is_blocked_ip(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "2001:1::1",
        "2001:2:1::1",
        "2001:30::1",
        "2001:db7::1",
        "2001:db9::1",
        "2001:4860:4860::8888",
        "2003::1",
        "2606:4700:4700::1111",
        "3fff:1000::1",
    ] {
        assert!(!is_blocked_ip(ip.parse().unwrap()), "{ip}");
    }
}

#[test]
fn allowing_a_translation_prefix_still_checks_the_embedded_ipv4() {
    for (prefix, format) in [
        ("::ffff:0:0/96", "::ffff:"),
        ("::ffff:0:0:0/96", "::ffff:0:"),
        ("::/96", "::"),
        ("64:ff9b::/96", "64:ff9b::"),
        ("64:ff9b:1::/48", "64:ff9b:1::"),
    ] {
        let allowed = policy(&[prefix], false);
        assert!(!blocked(&allowed, &format!("{format}8.8.8.8")), "{prefix}");
        for ip in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "168.63.129.16"] {
            assert!(blocked(&allowed, &format!("{format}{ip}")), "{format}{ip}");
        }
        // The embedded address may be allowed on its own.
        let both = policy(&[prefix, "10.0.0.0/8"], false);
        assert!(!blocked(&both, &format!("{format}10.0.0.1")), "{prefix}");
        assert!(blocked(&both, &format!("{format}169.254.169.254")));
        // The IPv4 range alone does not open the translated form.
        let ipv4_only = policy(&["10.0.0.0/8"], true);
        assert!(blocked(&ipv4_only, &format!("{format}10.0.0.1")));
        assert!(blocked(&ipv4_only, &format!("{format}127.0.0.1")));
    }
}

/// RFC 6052 section 2.2 places the IPv4 address differently per prefix length.
#[test]
fn every_layout_of_the_local_nat64_prefix_is_decoded() {
    let allowed = policy(&["64:ff9b:1::/48"], false);
    for ip in [
        "64:ff9b:1:a9fe:a9:fe00::",      // /48 layout of 169.254.169.254
        "64:ff9b:1:12a9:fe:a9fe::",      // /56
        "64:ff9b:1:1234:a9:fea9:fe00:0", // /64
        "64:ff9b:1:1234::a9fe:a9fe",     // /96
        "64:ff9b:1::",                   // 0.0.0.0 in every layout
    ] {
        assert!(blocked(&allowed, ip), "{ip}");
    }
    assert!(!blocked(&allowed, "64:ff9b:1:808:8:800::"));
}

#[test]
fn embedded_ipv4_ignores_native_addresses() {
    for ip in ["::1", "2606:4700:4700::1111", "fd00::1", "fe80::7f00:1"] {
        assert!(
            embedded_ipv4(ip.parse::<Ipv6Addr>().unwrap()).is_empty(),
            "{ip}"
        );
    }
    assert!(!blocked(&policy(&["::1/128"], false), "::1"));
    assert!(blocked(&policy(&["::/96"], false), "::"));
}

#[test]
fn loopback_opt_in_covers_loopback_only() {
    let loopback = policy(&[], true);
    for ip in ["127.0.0.1", "127.9.9.9", "::1"] {
        assert!(!blocked(&loopback, ip), "{ip}");
    }
    for ip in [
        "0.0.0.0",
        "10.0.0.1",
        "169.254.169.254",
        "::",
        "::ffff:127.0.0.1",
    ] {
        assert!(blocked(&loopback, ip), "{ip}");
    }
}

#[test]
fn equivalent_policies_are_equal_and_invalid_ones_are_refused() {
    let a = policy(&["10.1.2.3/8", "fd00::/64", "192.168.0.0/16"], false);
    let b = policy(
        &["192.168.7.7/16", "10.0.0.0/8", "fd00::1/64", "10.0.0.0/8"],
        false,
    );
    assert_eq!(a, b);
    assert_ne!(a, policy(&["10.0.0.0/8"], false));
    assert_ne!(EgressPolicy::default(), policy(&[], true));
    assert!(!EgressPolicy::default().has_overrides());
    for bad in [
        "10.0.0.0",
        "10.0.0.0/33",
        "example.test/8",
        "",
        "10.0.0.0/+8",
    ] {
        assert!(
            matches!(
                EgressPolicy::parse(&["10.0.0.0/8", bad], false),
                Err(MastError::Validation(_))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn url_literals_are_checked_in_every_spelling() {
    for url in [
        "http://127.0.0.1/",
        "http://127.1/",
        "http://2130706433/",
        "http://0x7f.0.0.1/",
        "http://0177.0.0.1/",
        "http://127.0.0.1./",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:7f00:1]/",
        "https://[64:ff9b::a9fe:a9fe]/",
        "http://169.254.169.254/latest/meta-data",
    ] {
        assert!(
            matches!(
                check_url_literal(&Url::parse(url).unwrap(), &EgressPolicy::default()),
                Err(MastError::Forbidden(_))
            ),
            "{url}"
        );
    }
    for url in [
        "https://8.8.8.8/",
        "https://example.test/",
        "http://localhost/",
    ] {
        check_url_literal(&Url::parse(url).unwrap(), &EgressPolicy::default()).unwrap();
    }
    let ftp = Url::parse("ftp://8.8.8.8/").unwrap();
    assert!(check_url_literal(&ftp, &EgressPolicy::default()).is_err());
}

#[tokio::test]
async fn validation_resolves_names_and_refuses_ambiguous_urls() {
    let localhost = Url::parse("http://localhost:8000/").unwrap();
    assert!(matches!(
        validate_outbound_url(&localhost, &EgressPolicy::default()).await,
        Err(MastError::Forbidden(_))
    ));
    let addresses = validate_outbound_url(&localhost, &policy(&[], true))
        .await
        .unwrap();
    assert!(!addresses.is_empty());
    assert!(
        addresses
            .iter()
            .all(|a| a.ip().is_loopback() && a.port() == 8000)
    );
    for url in [
        "http://user@8.8.8.8/",
        "http://8.8.8.8/#x",
        "http://8.8.8.8:0/",
    ] {
        assert!(
            matches!(
                validate_outbound_url(&Url::parse(url).unwrap(), &EgressPolicy::default()).await,
                Err(MastError::Validation(_))
            ),
            "{url}"
        );
    }
}
