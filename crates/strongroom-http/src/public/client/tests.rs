use super::*;
use crate::test_support::{from_peer, request};
use rama::http::Method;

fn resolver(blocks: &[&str]) -> ClientResolver {
    let blocks: Vec<_> =
        blocks.iter().map(|block| TrustedProxy::new(block).expect("block")).collect();
    ClientResolver::new(&blocks)
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("address")
}

#[test]
fn forwarded_addresses_count_only_from_trusted_peers() {
    let resolver = resolver(&["10.0.0.0/8", "::1"]);
    let cases: &[(&str, &[&str], &str)] = &[
        // Untrusted peers: forwarding headers are client-controlled.
        ("203.0.113.9", &["198.51.100.1"], "203.0.113.9"),
        ("2001:db8::1", &["10.0.0.1"], "2001:db8::1"),
        // Trusted peer: rightmost untrusted hop, skipping trusted proxies.
        ("10.0.0.2", &["198.51.100.1"], "198.51.100.1"),
        ("10.0.0.2", &["6.6.6.6, 198.51.100.1, 10.0.0.3"], "198.51.100.1"),
        ("10.0.0.2", &["6.6.6.6", "198.51.100.1, 10.0.0.3"], "198.51.100.1"),
        ("::ffff:10.0.0.2", &[" 198.51.100.1 "], "198.51.100.1"),
        ("::1", &["::ffff:198.51.100.7"], "198.51.100.7"),
        // No usable hop: fall back to the nearest trusted address.
        ("10.0.0.2", &[], "10.0.0.2"),
        ("10.0.0.2", &["garbage"], "10.0.0.2"),
        ("10.0.0.2", &["198.51.100.1, garbage, 10.0.0.3"], "10.0.0.3"),
        ("10.0.0.2", &["198.51.100.1:443"], "10.0.0.2"),
    ];
    for (peer, forwarded, expected) in cases {
        let headers: Vec<_> = forwarded.iter().map(|value| ("x-forwarded-for", *value)).collect();
        let req = from_peer(request(Method::POST, "/auth/login", &headers, ""), ip(peer));
        let client = resolver.resolve(&req);
        assert_eq!(client.peer, Some(ip(peer).to_canonical()), "{peer} {forwarded:?}");
        assert_eq!(client.ip, Some(ip(expected)), "{peer} {forwarded:?}");
    }
}

#[test]
fn nothing_is_trusted_by_default_and_long_chains_are_bounded() {
    let req = from_peer(
        request(Method::POST, "/auth/login", &[("x-forwarded-for", "198.51.100.1")], ""),
        ip("127.0.0.1"),
    );
    assert_eq!(resolver(&[]).resolve(&req).ip, Some(ip("127.0.0.1")));

    let chain = vec!["10.0.0.9"; MAX_HOPS + 1].join(", ");
    let chain = format!("198.51.100.1, {chain}");
    let req = from_peer(
        request(Method::POST, "/auth/login", &[("x-forwarded-for", &chain)], ""),
        ip("10.0.0.2"),
    );
    assert_eq!(resolver(&["10.0.0.0/8"]).resolve(&req).ip, Some(ip("10.0.0.9")));
}

#[test]
fn budget_keys_group_ipv6_by_64_and_unknown_peers_together() {
    let key = |value: Option<&str>| Client { peer: None, ip: value.map(ip) }.key();
    assert_eq!(key(Some("2001:db8:1:2:aaaa::1")), key(Some("2001:db8:1:2:bbbb::2")));
    assert_ne!(key(Some("2001:db8:1:2::1")), key(Some("2001:db8:1:3::1")));
    assert_eq!(key(Some("203.0.113.9")), ip("203.0.113.9"));
    assert_ne!(key(Some("203.0.113.9")), key(Some("203.0.113.10")));
    assert_eq!(key(None), ip("::"));
    let req = request(Method::POST, "/auth/login", &[], "");
    assert_eq!(resolver(&["0.0.0.0/0"]).resolve(&req), Client { peer: None, ip: None });
}
