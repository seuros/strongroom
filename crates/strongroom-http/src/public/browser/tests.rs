use super::*;
use rama::http::Body;
use strongroom_core::config::BrowserOrigin;

fn policy() -> BrowserPolicy {
    BrowserPolicy::new(&BrowserConfig {
        allowed_origins: vec![
            BrowserOrigin::new("https://app.example.test").expect("origin"),
            BrowserOrigin::new("https://*.tenant.test").expect("subdomains"),
        ],
    })
}

fn headers(values: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in values {
        headers.append(*name, HeaderValue::from_static(value));
    }
    headers
}

#[test]
fn origin_and_intent_require_exact_single_values() {
    let policy = policy();
    for (values, mutation, allowed) in [
        (vec![], true, true), // API intent is checked separately.
        (vec![("origin", "https://app.example.test")], true, true),
        (vec![("origin", "https://evil.example.test")], true, false),
        (vec![("origin", "null")], true, false),
        (vec![("origin", "https://app.example.test/")], true, false),
        (vec![("origin", "https://app.example.test:443")], true, false),
        (vec![("origin", "https://app.example.test.evil.test")], true, false),
        (vec![("origin", "https://acme.tenant.test")], true, true),
        (vec![("origin", "https://a.b.tenant.test")], true, true),
        (vec![("origin", "https://tenant.test")], true, false),
        (vec![("origin", "https://.tenant.test")], true, false),
        (vec![("origin", "https://ACME.tenant.test")], true, false),
        (vec![("origin", "http://acme.tenant.test")], true, false),
        (vec![("origin", "https://acme.tenant.test:8443")], true, false),
        (vec![("origin", "https://acme.tenant.test.evil.test")], true, false),
        (vec![("origin", "https://eviltenant.test")], true, false),
        (vec![("origin", "https://evil.test/.tenant.test")], true, false),
        (
            vec![("origin", "https://app.example.test"), ("origin", "https://app.example.test")],
            true,
            false,
        ),
        (vec![("sec-fetch-site", "same-origin")], true, false),
        (vec![("sec-fetch-site", "cross-site")], false, false),
        (vec![("sec-fetch-site", "same-origin")], false, true),
    ] {
        assert_eq!(policy.check(&headers(&values), mutation).is_ok(), allowed, "{values:?}");
    }
    for (values, allowed) in [
        (vec![], false),
        (vec![(INTENT_HEADER, "1")], true),
        (vec![(INTENT_HEADER, "true")], false),
        (vec![(INTENT_HEADER, "1"), (INTENT_HEADER, "1")], false),
    ] {
        assert_eq!(BrowserPolicy::intent(&headers(&values)).is_ok(), allowed);
    }
}

#[test]
fn preflight_is_exact_and_does_not_reflect_untrusted_origins_or_headers() {
    let policy = policy();
    for (origin, method, requested, allowed) in [
        ("https://app.example.test", "POST", "content-type, x-strongroom-request", true),
        ("https://app.example.test", "POST", "X-Strongroom-Request", true),
        ("https://evil.example.test", "POST", "x-strongroom-request", false),
        ("https://acme.tenant.test", "POST", "x-strongroom-request", true),
        ("https://acme.tenant.test.evil.test", "POST", "x-strongroom-request", false),
        ("null", "POST", "x-strongroom-request", false),
        ("https://app.example.test", "DELETE", "x-strongroom-request", false),
        ("https://app.example.test", "POST", "content-type", false),
        ("https://app.example.test", "POST", "*", false),
        ("https://app.example.test", "POST", "cookie, x-strongroom-request", false),
    ] {
        let req = Request::builder()
            .method("OPTIONS")
            .uri("/auth/login")
            .header("origin", origin)
            .header("access-control-request-method", method)
            .header("access-control-request-headers", requested)
            .body(Body::empty())
            .expect("preflight");
        let result = policy.preflight(&req, "POST");
        assert_eq!(result.is_ok(), allowed, "{origin} {method} {requested}");
        if let Ok(response) = result {
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
            assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], origin);
            assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
            assert_eq!(response.headers()[header::ACCESS_CONTROL_MAX_AGE], "600");
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(!response.headers().contains_key(header::SET_COOKIE));
        }
    }
}
