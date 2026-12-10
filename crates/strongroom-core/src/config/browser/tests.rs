use super::*;

#[test]
fn origins_are_exact_and_canonical_with_loopback_only_http() {
    for (input, expected) in [
        ("https://APP.example.test:443", "https://app.example.test"),
        ("https://app.example.test:8443/", "https://app.example.test:8443"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("http://[::1]:8080", "http://[::1]:8080"),
        ("https://*.Example.test", "https://*.example.test"),
        ("https://*.example.test:443/", "https://*.example.test"),
        ("https://*.example.test:8443", "https://*.example.test:8443"),
    ] {
        assert_eq!(BrowserOrigin::new(input).expect("origin").as_str(), expected);
    }
    for input in [
        "null",
        "*",
        "https://*.test",
        "https://*.localhost",
        "https://*.",
        "https://*..example.test",
        "https://*.*.example.test",
        "https://a.*.example.test",
        "https://*.127.0.0.1",
        "https://*.[::1]",
        "http://*.example.test",
        "https://*.example.test/path",
        "https://*.example.test?x=y",
        "https://*.user@example.test",
        "https://*.example.test\n",
        "https://*.example.test\\evil",
        "http://app.example.test",
        "https://user:pass@app.example.test",
        "https://@app.example.test",
        "https://app.example.test/path",
        "https://app.example.test?x=y",
        "https://app.example.test#fragment",
        "https://app.example.test\\evil",
        " https://app.example.test",
        "https://app.example.test\n",
        "file:///tmp/x",
        "data:text/plain,x",
        "https://",
    ] {
        assert!(BrowserOrigin::new(input).is_err(), "{input:?}");
    }
}

#[test]
fn browser_allowlist_is_bounded_and_rejects_canonical_duplicates() {
    let origin = BrowserOrigin::new("https://app.example.test").expect("origin");
    assert!(BrowserConfig::default().validate().is_ok());
    assert!(
        BrowserConfig { allowed_origins: vec![origin.clone(), origin.clone()] }.validate().is_err()
    );
    assert!(BrowserConfig { allowed_origins: vec![origin; 33] }.validate().is_err());
}

#[test]
fn subdomain_origins_match_lowercase_labels_on_the_same_port_only() {
    let subdomains = BrowserOrigin::new("https://*.example.test").expect("subdomains");
    for origin in
        ["https://app.example.test", "https://a.b-c.example.test", "https://x1.example.test"]
    {
        assert!(subdomains.matches(origin), "{origin}");
    }
    for origin in [
        "https://example.test",
        "https://.example.test",
        "https://a..example.test",
        "https://-a.example.test",
        "https://a-.example.test",
        "https://App.example.test",
        "https://a_b.example.test",
        "https://app.example.test:8443",
        "https://app.example.test.evil.test",
        "https://evilexample.test",
        "https://evil.test/.example.test",
        "https://user@app.example.test",
        "http://app.example.test",
        "null",
    ] {
        assert!(!subdomains.matches(origin), "{origin}");
    }
    let exact = BrowserOrigin::new("https://app.example.test").expect("origin");
    assert!(exact.matches("https://app.example.test"));
    assert!(!exact.matches("https://a.app.example.test"));
}
