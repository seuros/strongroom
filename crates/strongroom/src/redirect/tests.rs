use super::*;

#[test]
fn registration_admits_https_loopback_literals_and_localhost() {
    for (uri, kind) in [
        ("https://claude.ai/api/mcp/auth_callback", RedirectKind::Https),
        ("https://app.example.test:8443/cb?tenant=a", RedirectKind::Https),
        ("https://127.0.0.1/cb", RedirectKind::Https),
        ("http://127.0.0.1/callback", RedirectKind::LoopbackIp),
        ("http://127.0.0.1:53682/callback", RedirectKind::LoopbackIp),
        ("http://[::1]/callback", RedirectKind::LoopbackIp),
        ("http://[::1]:8080/callback", RedirectKind::LoopbackIp),
        ("http://localhost/callback", RedirectKind::Localhost),
        ("http://localhost:3000/oauth/callback", RedirectKind::Localhost),
    ] {
        assert_eq!(validate_redirect_uri(uri), Ok(kind), "{uri}");
    }
}

#[test]
fn registration_refuses_every_rule_it_breaks() {
    let long = format!("https://a.test/{}", "x".repeat(MAX_REDIRECT_URI_BYTES));
    for (uri, error) in [
        ("", RedirectUriError::Length),
        (long.as_str(), RedirectUriError::Length),
        ("https://a.test/c b", RedirectUriError::Characters),
        ("https://a.test/\u{e9}", RedirectUriError::Characters),
        ("https://a.test/cb\t", RedirectUriError::Characters),
        ("https://a.test/cb#frag", RedirectUriError::Fragment),
        ("https://a.test/cb#", RedirectUriError::Fragment),
        ("HTTPS://a.test/cb", RedirectUriError::Scheme),
        ("ftp://a.test/cb", RedirectUriError::Scheme),
        ("http://example.test/cb", RedirectUriError::Host),
        ("http://LOCALHOST/cb", RedirectUriError::Host),
        ("http://127.1/cb", RedirectUriError::Host),
        ("http://127.0.0.2/cb", RedirectUriError::Host),
        ("http://[0:0:0:0:0:0:0:1]/cb", RedirectUriError::Host),
        ("http://localhost.evil.test/cb", RedirectUriError::Host),
        ("http://127.0.0.1:0/cb", RedirectUriError::Host),
        ("http://127.0.0.1:99999/cb", RedirectUriError::Host),
        ("http://127.0.0.1:/cb", RedirectUriError::Host),
        ("https:///cb", RedirectUriError::Host),
        ("https://user@a.test/cb", RedirectUriError::Userinfo),
        ("https://user:pw@a.test:8443/cb", RedirectUriError::Userinfo),
        ("http://evil.test@localhost/cb", RedirectUriError::Userinfo),
    ] {
        assert_eq!(validate_redirect_uri(uri), Err(error), "{uri}");
    }
}

#[test]
fn registration_refuses_reserved_query_parameters_however_encoded() {
    for name in RESERVED_QUERY_PARAMETERS {
        let uri = format!("https://a.test/cb?{name}=x");
        assert_eq!(validate_redirect_uri(&uri), Err(RedirectUriError::ReservedParameter));
        let bare = format!("https://a.test/cb?a=1&{name}");
        assert_eq!(validate_redirect_uri(&bare), Err(RedirectUriError::ReservedParameter));
    }
    for uri in [
        "https://a.test/cb?%63ode=x",
        "https://a.test/cb?st%61te=x",
        "https://a.test/cb?STATE=x",
        "https://a.test/cb?error%5Fdescription=x",
        "http://127.0.0.1/cb?%69ss=1",
    ] {
        assert_eq!(validate_redirect_uri(uri), Err(RedirectUriError::ReservedParameter), "{uri}");
    }
    // Names that merely contain a reserved one are fine.
    assert!(validate_redirect_uri("https://a.test/cb?codes=1&statement=2").is_ok());
}

#[test]
fn matching_is_exact_except_the_port_of_a_loopback_literal() {
    let registered = "http://127.0.0.1/callback";
    assert!(redirect_uri_matches(registered, registered));
    assert!(redirect_uri_matches(registered, "http://127.0.0.1:53682/callback"));
    assert!(redirect_uri_matches("http://127.0.0.1:1/callback", "http://127.0.0.1/callback"));
    assert!(redirect_uri_matches("http://[::1]/cb?x=1", "http://[::1]:9/cb?x=1"));
    for requested in [
        "http://127.0.0.1:53682/callback/",
        "http://127.0.0.1:53682/Callback",
        "http://127.0.0.1:53682/callback?x=1",
        "http://[::1]:53682/callback",
        "http://localhost:53682/callback",
        "https://127.0.0.1:53682/callback",
        "http://127.0.0.1:0/callback",
        "http://127.0.0.1:53682/callback#x",
    ] {
        assert!(!redirect_uri_matches(registered, requested), "{requested}");
    }
    // `localhost` registered with a port is matched exactly, port included.
    let localhost = "http://localhost:3000/cb";
    assert!(redirect_uri_matches(localhost, localhost));
    assert!(!redirect_uri_matches(localhost, "http://localhost:3001/cb"));
    assert!(!redirect_uri_matches(localhost, "http://localhost/cb"));
    // https is exact: no normalization of case, port or trailing slash.
    let https = "https://a.test/cb";
    assert!(redirect_uri_matches(https, https));
    for requested in ["https://A.test/cb", "https://a.test:443/cb", "https://a.test/cb/"] {
        assert!(!redirect_uri_matches(https, requested), "{requested}");
    }
    // An exact copy of a URI that breaks the rules still never matches.
    assert!(!redirect_uri_matches("https://a.test/cb?code=1", "https://a.test/cb?code=1"));
}

#[test]
fn registration_admits_reverse_domain_private_use_schemes_without_authority() {
    for uri in [
        "com.example.app:/callback",
        "com.example.app:/",
        "io.element.app:/oauth/cb?flow=login",
        "org.matrix-dev.app2:/cb",
        "com.example.app:/cb//deeper",
        "a.b:/cb",
    ] {
        assert_eq!(validate_redirect_uri(uri), Ok(RedirectKind::PrivateUse), "{uri}");
    }
    let long_label = format!("com.{}:/cb", "a".repeat(64));
    for (uri, error) in [
        // An authority, or no path: RFC 8252 §7.1 and Matrix want `scheme:/path`.
        ("com.example.app://callback", RedirectUriError::PrivateUse),
        ("com.example.app://host/callback", RedirectUriError::PrivateUse),
        ("com.example.app:callback", RedirectUriError::PrivateUse),
        ("com.example.app:", RedirectUriError::PrivateUse),
        ("com.example.app:/cb#x", RedirectUriError::Fragment),
        ("com.example.app:/cb#", RedirectUriError::Fragment),
        ("com.example.app:/cb?code=1", RedirectUriError::ReservedParameter),
        ("com.example.app:/cb?%73tate=1", RedirectUriError::ReservedParameter),
        ("com.example.app:/c b", RedirectUriError::Characters),
        // Well-known schemes have no dot: never a reverse domain.
        ("javascript:/alert(1)", RedirectUriError::Scheme),
        ("data:/text/html,x", RedirectUriError::Scheme),
        ("file:/etc/passwd", RedirectUriError::Scheme),
        ("http:/cb", RedirectUriError::Scheme),
        ("https:/cb", RedirectUriError::Scheme),
        ("myapp:/cb", RedirectUriError::Scheme),
        // Not a lower-case reverse domain name.
        ("Com.Example.App:/cb", RedirectUriError::Scheme),
        ("com..app:/cb", RedirectUriError::Scheme),
        (".com.app:/cb", RedirectUriError::Scheme),
        ("com.app.:/cb", RedirectUriError::Scheme),
        ("com.-app:/cb", RedirectUriError::Scheme),
        ("com.app-:/cb", RedirectUriError::Scheme),
        ("1com.app:/cb", RedirectUriError::Scheme),
        ("com.app_x:/cb", RedirectUriError::Scheme),
        ("com.ex+app:/cb", RedirectUriError::Scheme),
        (long_label.as_str(), RedirectUriError::Scheme),
        ("/relative/cb", RedirectUriError::Scheme),
    ] {
        assert_eq!(validate_redirect_uri(uri), Err(error), "{uri}");
    }
}

#[test]
fn private_use_uris_match_exactly_and_name_their_domain() {
    let registered = "com.example.app:/callback";
    assert!(redirect_uri_matches(registered, registered));
    for requested in [
        "com.example.app:/callback/",
        "com.example.app:/Callback",
        "com.example.app:/callback?x=1",
        "com.example.app2:/callback",
        "com.example.app://callback",
        "http://localhost/callback",
    ] {
        assert!(!redirect_uri_matches(registered, requested), "{requested}");
    }
    assert_eq!(private_use_scheme(registered), Some("com.example.app"));
    assert_eq!(private_use_domain(registered).as_deref(), Some("app.example.com"));
    assert_eq!(private_use_domain("io.element:/cb?x=1").as_deref(), Some("element.io"));
    for other in ["https://app.example.com/cb", "com.example.app://cb", "http://localhost/cb"] {
        assert_eq!(private_use_scheme(other), None, "{other}");
        assert_eq!(private_use_domain(other), None, "{other}");
    }
    assert!(RedirectKind::Localhost.is_loopback() && RedirectKind::LoopbackIp.is_loopback());
    assert!(!RedirectKind::Https.is_loopback() && !RedirectKind::PrivateUse.is_loopback());
}

#[test]
fn localhost_registered_without_a_port_matches_any_port() {
    let registered = "http://localhost/callback";
    for requested in [
        registered,
        "http://localhost:53682/callback",
        "http://localhost:1/callback",
        "http://localhost:80/callback",
    ] {
        assert!(redirect_uri_matches(registered, requested), "{requested}");
    }
    assert!(redirect_uri_matches("http://localhost/cb?x=1", "http://localhost:9/cb?x=1"));
    for requested in [
        "http://localhost:53682/callback/",
        "http://localhost:53682/Callback",
        "http://localhost:53682/callback?x=1",
        "http://127.0.0.1:53682/callback",
        "http://[::1]:53682/callback",
        "https://localhost:53682/callback",
        "http://LOCALHOST:53682/callback",
        "http://localhost:0/callback",
        "http://localhost:53682/callback#x",
    ] {
        assert!(!redirect_uri_matches(registered, requested), "{requested}");
    }
    assert_eq!(
        find_redirect_uri(&["https://a.test/cb", registered], "http://localhost:4000/callback"),
        Some(registered)
    );
}

#[test]
fn finds_the_registered_uri_a_request_matches() {
    let registered = ["https://a.test/cb".to_owned(), "http://127.0.0.1/cb".to_owned()];
    assert_eq!(find_redirect_uri(&registered, "https://a.test/cb"), Some("https://a.test/cb"));
    assert_eq!(
        find_redirect_uri(&registered, "http://127.0.0.1:4000/cb"),
        Some("http://127.0.0.1/cb")
    );
    assert_eq!(find_redirect_uri(&registered, "https://b.test/cb"), None);
    assert_eq!(find_redirect_uri::<String>(&[], "https://a.test/cb"), None);
}
