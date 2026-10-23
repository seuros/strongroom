use super::*;
use strongroom_core::config::SameSite;

const BEARER_ID: &str = "sr1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const COOKIE_ID: &str = "sr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn config(secure: bool, http_only: bool, same_site: SameSite) -> CookieConfig {
    CookieConfig {
        name: "strongroom_session".to_owned(),
        secure,
        http_only,
        same_site,
        path: "/".to_owned(),
    }
}

/// RFC 9110's example date: `Sun, 06 Nov 1994 08:49:37 GMT`.
fn rfc_example_date() -> Timestamp {
    Timestamp::from_second(784_111_777).expect("timestamp")
}

/// One hour before [`rfc_example_date`].
fn an_hour_earlier() -> Timestamp {
    Timestamp::from_second(784_108_177).expect("timestamp")
}

#[test]
fn renders_set_cookie_values() {
    let cases = [
        (true, true, SameSite::Lax, "; Path=/; Secure; HttpOnly; SameSite=Lax"),
        (false, true, SameSite::Strict, "; Path=/; HttpOnly; SameSite=Strict"),
        (true, false, SameSite::None, "; Path=/; Secure; SameSite=None"),
    ];
    for (secure, http_only, same_site, attributes) in cases {
        let cookie = SessionCookie::new(&config(secure, http_only, same_site)).expect("cookie");
        let token = BEARER_ID.parse().expect("token");
        let issued = cookie.issue(&token, Timestamp::now() + jiff::SignedDuration::from_hours(1));
        assert!(issued.expect("header value").is_sensitive());
        assert!(cookie.clear().is_sensitive());
        assert_eq!(
            cookie.render(&token, rfc_example_date(), an_hour_earlier()),
            format!(
                "strongroom_session={BEARER_ID}; Expires=Sun, 06 Nov 1994 08:49:37 GMT; Max-Age=3600{attributes}"
            ),
        );
        assert_eq!(
            cookie.clear().to_str().expect("ascii"),
            format!("strongroom_session=; Max-Age=0{attributes}"),
        );
    }
}

#[test]
fn render_uses_an_exactly_sized_cookie_buffer() {
    let cookie = SessionCookie::new(&config(true, true, SameSite::Lax)).expect("cookie");
    let token = BEARER_ID.parse().expect("token");
    let expires = rfc_example_date();
    for (seconds, max_age) in [(0, "0"), (9, "9"), (10, "10"), (3600, "3600"), (-5, "0")] {
        let now = expires - jiff::SignedDuration::from_secs(seconds);
        let value = cookie.render(&token, expires, now);
        assert!(value.contains(&format!("; Max-Age={max_age};")), "{value}");
        assert_eq!(value.len(), value.capacity(), "size estimate must be exact: {value}");
    }
}

#[test]
fn prefixed_names_survive_namespacing() {
    let mut config = CookieConfig::default();
    config.name = format!("{}_users", config.name);
    let cookie = SessionCookie::new(&config).expect("cookie");
    let issued =
        cookie.render(&BEARER_ID.parse().expect("token"), rfc_example_date(), an_hour_earlier());
    assert!(
        issued.starts_with(&format!("__Host-strongroom_session_users={BEARER_ID};")),
        "{issued}"
    );
    assert!(issued.ends_with("; Path=/; Secure; HttpOnly; SameSite=Lax"), "{issued}");
    assert!(!issued.to_ascii_lowercase().contains("domain="), "{issued}");
}

#[test]
fn reads_token_from_bearer_or_cookie_without_invalid_authorization_fallback() {
    type Pairs = Vec<(&'static str, String)>;
    let cases: [(Pairs, Option<&str>); 15] = [
        (vec![], None),
        (vec![("authorization", format!("Bearer {BEARER_ID}"))], Some(BEARER_ID)),
        (vec![("authorization", format!("bearer  {BEARER_ID} "))], Some(BEARER_ID)),
        (vec![("authorization", format!("Basic {BEARER_ID}"))], None),
        (vec![("cookie", format!("strongroom_session={COOKIE_ID}"))], Some(COOKIE_ID)),
        // A valueless cookie before ours must not stop the scan.
        (
            vec![("cookie", format!("theme=dark; flag; strongroom_session={COOKIE_ID}"))],
            Some(COOKIE_ID),
        ),
        (
            vec![
                ("cookie", "theme=dark".to_owned()),
                ("cookie", format!("strongroom_session={COOKIE_ID}")),
            ],
            Some(COOKIE_ID),
        ),
        // Another cookie's obs-text (UTF-8) value must not hide ours.
        (
            vec![("cookie", format!("theme=caf\u{e9}; strongroom_session={COOKIE_ID}"))],
            Some(COOKIE_ID),
        ),
        (
            vec![
                ("cookie", "pr\u{e9}f=\u{2713}".to_owned()),
                ("cookie", format!("strongroom_session={COOKIE_ID}")),
            ],
            Some(COOKIE_ID),
        ),
        (vec![("cookie", format!("strongroom_session={COOKIE_ID}\u{e9}"))], None),
        (vec![("cookie", "strongroom_session=nope".to_owned())], None),
        (vec![("cookie", format!("strongroom_session_x={COOKIE_ID}"))], None),
        (
            vec![
                ("authorization", format!("Bearer {BEARER_ID}")),
                ("cookie", format!("strongroom_session={COOKIE_ID}")),
            ],
            Some(BEARER_ID),
        ),
        (
            vec![
                ("authorization", "Bearer junk".to_owned()),
                ("cookie", format!("strongroom_session={COOKIE_ID}")),
            ],
            None,
        ),
        (vec![("authorization", "Bearer".to_owned())], None),
    ];

    let cookie = SessionCookie::new(&config(true, true, SameSite::Lax)).expect("cookie");
    for (pairs, expected) in cases {
        let mut headers = HeaderMap::new();
        for (name, value) in &pairs {
            // Raw bytes: browsers send UTF-8 cookie values as obs-text.
            headers.append(*name, HeaderValue::from_bytes(value.as_bytes()).expect("header value"));
        }
        let actual = cookie.token(&headers).map(|token| token.expose());
        assert_eq!(actual.as_ref().map(|wire| wire.as_str()), expected, "headers: {pairs:?}");
    }
}

#[test]
fn rejects_duplicate_and_legacy_credentials() {
    let cookie = SessionCookie::new(&config(true, true, SameSite::Lax)).expect("cookie");
    let cases = [
        vec![("authorization", format!("Bearer {BEARER_ID}")); 2],
        vec![("cookie", format!("strongroom_session={COOKIE_ID}")); 2],
        vec![("cookie", format!("strongroom_session={COOKIE_ID}; strongroom_session={COOKIE_ID}"))],
        vec![("cookie", format!("strongroom_session; strongroom_session={COOKIE_ID}"))],
        vec![
            ("authorization", "Basic nope".to_owned()),
            ("cookie", format!("strongroom_session={COOKIE_ID}")),
        ],
        vec![("authorization", "Bearer 00000000-0000-0000-0000-000000000000".to_owned())],
        vec![("cookie", "strongroom_session=00000000-0000-0000-0000-000000000000".to_owned())],
        vec![("authorization", format!("Bearer {}", "A".repeat(1024)))],
    ];
    for pairs in cases {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(name, HeaderValue::from_str(&value).expect("header"));
        }
        assert!(cookie.token(&headers).is_none());
    }
}
