use super::*;

#[test]
fn blocks_parse_canonically_and_match_their_members() {
    let ip = |value: &str| value.parse::<IpAddr>().expect("address");
    let cases: &[(&str, &[&str], &[&str])] = &[
        (
            "10.0.0.0/8",
            &["10.0.0.1", "10.255.255.255", "::ffff:10.1.2.3"],
            &["11.0.0.1", "::a00:1"],
        ),
        ("127.0.0.1", &["127.0.0.1", "::ffff:127.0.0.1"], &["127.0.0.2"]),
        ("::1/128", &["::1"], &["::2", "127.0.0.1"]),
        ("fd00::/8", &["fd12::1"], &["fe80::1", "10.0.0.1"]),
        ("0.0.0.0/0", &["203.0.113.9", "::ffff:203.0.113.9"], &["2001:db8::1"]),
        ("::/0", &["2001:db8::1"], &["203.0.113.9"]),
    ];
    for (block, inside, outside) in cases {
        let proxy = TrustedProxy::new(block).unwrap_or_else(|err| panic!("{block}: {err}"));
        for member in *inside {
            assert!(proxy.contains(ip(member)), "{block} should contain {member}");
        }
        for other in *outside {
            assert!(!proxy.contains(ip(other)), "{block} should not contain {other}");
        }
    }
}

#[test]
fn rejects_ambiguous_blocks() {
    for block in [
        "",
        "10.0.0.1/8",
        "10.0.0.0/33",
        "::/129",
        "10.0.0.0/",
        "10.0.0.0/+8",
        "10.0.0.0/-1",
        "10.0.0.0/8/8",
        "::ffff:10.0.0.0/104",
        "localhost",
        "10.0.0.0 /8",
    ] {
        assert!(TrustedProxy::new(block).is_err(), "{block:?}");
    }
}
