use super::*;

fn v4(text: &str) -> IpAddr {
    IpAddr::V4(text.parse().expect("ipv4"))
}

fn v6(text: &str) -> IpAddr {
    IpAddr::V6(text.parse().expect("ipv6"))
}

#[test]
fn public_addresses_are_admitted() {
    for address in [
        v4("1.1.1.1"),
        v4("93.184.216.34"),
        v4("100.63.255.255"),
        v4("100.128.0.1"),
        v4("172.32.0.1"),
        v4("198.20.0.1"),
        v4("223.255.255.254"),
        v6("2606:4700:4700::1111"),
        v6("2a01:4f8::1"),
        v6("::ffff:1.1.1.1"),
        v6("64:ff9b::101:101"),
        v6("2002:101:101::1"),
    ] {
        assert!(public_address(address), "{address}");
    }
}

#[test]
fn everything_else_is_refused() {
    for address in [
        v4("0.0.0.0"),
        v4("0.1.2.3"),
        v4("127.0.0.1"),
        v4("127.255.255.254"),
        v4("10.0.0.1"),
        v4("172.16.0.1"),
        v4("172.31.255.255"),
        v4("192.168.1.1"),
        v4("169.254.169.254"),
        v4("100.64.0.1"),
        v4("100.127.255.255"),
        v4("192.0.0.8"),
        v4("192.0.2.1"),
        v4("198.18.0.1"),
        v4("198.19.255.255"),
        v4("198.51.100.1"),
        v4("203.0.113.1"),
        v4("224.0.0.1"),
        v4("240.0.0.1"),
        v4("255.255.255.255"),
        v6("::"),
        v6("::1"),
        v6("::7f00:1"),
        v6("::ffff:127.0.0.1"),
        v6("::ffff:10.0.0.1"),
        v6("::ffff:169.254.169.254"),
        v6("64:ff9b::a00:1"),
        v6("64:ff9b::7f00:1"),
        v6("64:ff9b:1::1"),
        v6("2002:a00:1::1"),
        v6("2002:7f00:1::1"),
        v6("fc00::1"),
        v6("fd12:3456:789a::1"),
        v6("fe80::1"),
        v6("fec0::1"),
        v6("ff02::1"),
        v6("100::1"),
        v6("2001::1"),
        v6("2001:db8::1"),
        v6("3fff::1"),
    ] {
        assert!(!public_address(address), "{address}");
    }
}

#[test]
fn only_json_media_types_are_json() {
    for value in [
        "application/json",
        "Application/JSON; charset=utf-8",
        "application/cimd+json",
        " application/json ",
    ] {
        assert!(json_content_type(value), "{value}");
    }
    for value in ["text/html", "text/json", "application/jsonp", "application/", "", "json"] {
        assert!(!json_content_type(value), "{value}");
    }
}

#[test]
fn max_age_is_read_unless_storing_is_forbidden() {
    assert_eq!(max_age("max-age=600"), Some(Duration::from_secs(600)));
    assert_eq!(max_age("public, Max-Age=60"), Some(Duration::from_secs(60)));
    assert_eq!(max_age("no-store, max-age=600"), None);
    assert_eq!(max_age("max-age=600, no-cache"), None);
    assert_eq!(max_age("private, max-age=600"), None);
    assert_eq!(max_age("public"), None);
    assert_eq!(max_age("max-age=soon"), None);
}

#[tokio::test]
async fn destinations_that_are_not_public_https_are_refused_before_connecting() {
    let fetcher = Fetcher::public();
    for url in [
        "http://example.com/client.json",
        "ftp://example.com/client.json",
        "https://user@example.com/client.json",
        "https://example.com/client.json#x",
        "https://127.0.0.1/client.json",
        "https://127.0.0.1:8443/client.json",
        "https://10.0.0.5/client.json",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/client.json",
        "https://[fd00::1]/client.json",
        "https://[::ffff:127.0.0.1]/client.json",
        "not a url",
    ] {
        let refused = fetcher.json(url, 1024, Duration::from_secs(2)).await;
        assert_eq!(refused, Err(FetchError::Destination), "{url}");
    }
}

#[tokio::test]
async fn a_name_that_resolves_to_this_host_is_not_reached() {
    // `localhost` resolves, but only to loopback: nothing is left to connect to.
    let refused =
        Fetcher::public().json("https://localhost/client.json", 1024, Duration::from_secs(5)).await;
    assert_eq!(refused, Err(FetchError::Unreachable));
}
