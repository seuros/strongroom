//! The routes only named namespaces serve: link confirmation (registering
//! namespaces), recovery (namespaces with a service key) and password change
//! (every named namespace). All three take the browser mutation policy; the
//! two link routes parse their token strictly and spend a per-client budget.

use super::*;

use strongroom_core::config::{RecoveryLimits, VerifyLimits};

use crate::test_support::Reply;

const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");
const PASSWORD: &str = "correct horse battery";
/// Well formed: it reaches the (closed) database.
const BEARER: &str = "Bearer sr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const PASSWORD_PATH: &str = "/accounts/users/auth/password";

/// One link route: where it is, the token it takes, and what it counts and logs.
struct Link {
    path: &'static str,
    token: &'static str,
    body: fn(&str) -> String,
    counter: &'static str,
    log: &'static str,
}

const VERIFY: Link = Link {
    path: "/accounts/users/verify",
    token: "srv1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    body: verify_body,
    counter: "strongroom_verify_total",
    log: "verification link confirmed",
};

const RECOVER: Link = Link {
    path: "/accounts/users/recovery",
    token: "srr1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    body: recovery_body,
    counter: "strongroom_recovery_total",
    log: "recovery decision",
};

const LINKS: [&Link; 2] = [&VERIFY, &RECOVER];

fn verify_body(token: &str) -> String {
    serde_json::json!({ "token": token }).to_string()
}

fn recovery_body(token: &str) -> String {
    serde_json::json!({ "token": token, "password": PASSWORD }).to_string()
}

fn change_body() -> String {
    serde_json::json!({ "current_password": PASSWORD, "new_password": "staple battery horse" })
        .to_string()
}

/// Every test request comes from one unknown peer: lift its link budgets.
fn namespaced(edit: impl FnOnce(&mut Config)) -> PublicState {
    let mut config: Config = format!("{CONFIG}\n{ACCOUNTS}").parse().expect("namespace config");
    config.verify_limits.client_burst = u16::MAX.try_into().expect("nonzero");
    config.recovery_limits.client_burst = u16::MAX.try_into().expect("nonzero");
    edit(&mut config);
    PublicState::new(closed_pool(), &config).expect("state")
}

fn refusal(reply: &Reply) -> serde_json::Value {
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store", "{}", reply.text());
    assert!(!reply.headers.contains_key(header::SET_COOKIE));
    serde_json::from_str(reply.text()).expect("JSON error")
}

#[tokio::test]
async fn link_tokens_are_parsed_strictly_before_the_database() {
    let app = service(router(namespaced(|_| {})));
    for link in LINKS {
        let token = link.token;
        let prefix = &token[..5];
        let other = if prefix == "srv1_" { "srr1_" } else { "srv1_" };
        for wire in [
            "nope".to_owned(),
            token[..47].to_owned(),
            format!("{token}A"),
            format!(" {token}"),
            token.replacen(prefix, "sr1_A", 1),
            token.replacen(prefix, "srk1_", 1),
            // The other kind of link, with the very same secret.
            token.replacen(prefix, other, 1),
            token.replacen("Hh8", "Hh9", 1),
        ] {
            let reply = send(&app, request(Method::POST, link.path, &[], (link.body)(&wire))).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{} {wire}", link.path);
            assert_eq!(
                refusal(&reply),
                serde_json::json!({"error": "invalid_token", "reason": "invalid"})
            );
        }
        let mut bodies = vec![
            "{".to_owned(),
            r#"{"token": 7}"#.to_owned(),
            "{}".to_owned(),
            (link.body)(token).replacen('{', r#"{"next": "/admin", "#, 1),
        ];
        if link.path == RECOVER.path {
            bodies.push(verify_body(token));
        }
        for body in bodies {
            let reply = send(&app, request(Method::POST, link.path, &[], body.clone())).await;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{} {body}", link.path);
            assert_eq!(refusal(&reply), serde_json::json!({"error": "invalid json"}), "{body}");
        }
        let huge = (link.body)(&"x".repeat(crate::public::MAX_BODY_BYTES));
        let reply = send(&app, request(Method::POST, link.path, &[], huge)).await;
        assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", link.path);
        let reached = send(&app, request(Method::POST, link.path, &[], (link.body)(token))).await;
        assert_eq!(reached.status, StatusCode::SERVICE_UNAVAILABLE, "{}", reached.text());
    }
}

#[tokio::test]
async fn namespaced_mutations_take_the_browser_policy_and_answer_preflights() {
    let app = service(router(namespaced(|_| {})));
    let routes: [(&str, String, Headers<'_>); 3] = [
        (VERIFY.path, verify_body(VERIFY.token), &[]),
        (RECOVER.path, recovery_body(RECOVER.token), &[]),
        // Server-side callers send no Origin; the session is a bearer token.
        (PASSWORD_PATH, change_body(), &[("authorization", BEARER)]),
    ];
    for (path, body, credentials) in &routes {
        let cases: [(Headers<'_>, bool, StatusCode); 6] = [
            // Missing intent: an HTML form or a link a scanner follows.
            (&[], false, StatusCode::FORBIDDEN),
            (&[("origin", "https://evil.example.test")], true, StatusCode::FORBIDDEN),
            (&[("origin", "null")], true, StatusCode::FORBIDDEN),
            (&[("sec-fetch-site", "cross-site")], true, StatusCode::FORBIDDEN),
            (&[("origin", "https://app.example.test")], true, StatusCode::SERVICE_UNAVAILABLE),
            (&[("x-strongroom-request", "1")], true, StatusCode::FORBIDDEN),
        ];
        for (headers, intent, status) in cases {
            let headers = [headers, credentials].concat();
            let reply = if status == StatusCode::FORBIDDEN {
                let polls = Arc::new(AtomicUsize::new(0));
                let pending = Body::new(PendingBody(Arc::clone(&polls)));
                let mut req = request(Method::POST, path, &headers, pending);
                if !intent {
                    req.headers_mut().remove("x-strongroom-request");
                }
                let reply = send(&app, req).await;
                assert_eq!(polls.load(Ordering::Relaxed), 0, "refused before the body: {path}");
                assert!(!reply.headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
                reply
            } else {
                // An allowed origin gets as far as the (closed) database.
                let reply = send(&app, request(Method::POST, path, &headers, body.clone())).await;
                assert_eq!(
                    reply.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                    "https://app.example.test"
                );
                reply
            };
            assert_eq!(reply.status, status, "{path} {headers:?}");
        }
        let preflight = |requested: &'static str| {
            let mut headers = vec![
                ("origin", "https://app.example.test"),
                ("access-control-request-method", "POST"),
            ];
            if !requested.is_empty() {
                headers.push(("access-control-request-headers", requested));
            }
            request(Method::OPTIONS, path, &headers, "")
        };
        let answered = send(&app, preflight("content-type, x-strongroom-request")).await;
        assert_eq!(answered.status, StatusCode::NO_CONTENT, "{path}");
        assert_eq!(answered.headers[header::ACCESS_CONTROL_ALLOW_METHODS], "POST");
        // A preflight without the intent header is refused, as for every mutation.
        assert_eq!(send(&app, preflight("")).await.status, StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn each_route_is_served_only_where_its_namespace_allows_it_and_only_at_its_path() {
    let app = service(router(namespaced(|_| {})));
    let mut cases = vec![
        // `admin` neither registers nor has a service key, but it is named.
        (Method::POST, "/accounts/admin/verify".to_owned(), StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/admin/recovery".to_owned(), StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/admin/auth/password".to_owned(), StatusCode::UNAUTHORIZED),
        (Method::POST, "/verify".to_owned(), StatusCode::NOT_FOUND),
        (Method::POST, "/recovery".to_owned(), StatusCode::NOT_FOUND),
        (Method::POST, "/auth/password".to_owned(), StatusCode::NOT_FOUND),
        (Method::GET, PASSWORD_PATH.to_owned(), StatusCode::METHOD_NOT_ALLOWED),
        (Method::POST, "/accounts/users/service/recoveries".to_owned(), StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/users/service/registrations".to_owned(), StatusCode::NOT_FOUND),
        (Method::GET, "/accounts/users/service/events".to_owned(), StatusCode::NOT_FOUND),
    ];
    for link in LINKS {
        cases.extend([
            // A link a scanner follows, with anything after the path.
            (Method::GET, format!("{}/{}", link.path, link.token), StatusCode::NOT_FOUND),
            (Method::POST, format!("{}/{}", link.path, link.token), StatusCode::NOT_FOUND),
            (Method::GET, link.path.to_owned(), StatusCode::METHOD_NOT_ALLOWED),
            (Method::HEAD, link.path.to_owned(), StatusCode::METHOD_NOT_ALLOWED),
        ]);
    }
    for (method, path, status) in cases {
        let reply = send(&app, request(method.clone(), &path, &[], "")).await;
        assert_eq!(reply.status, status, "{method} {path}");
    }
    // The unscoped compatibility routes have no namespace to recover or change in.
    let unscoped = service(router(state()));
    for path in ["/recovery", "/verify", "/auth/password"] {
        let reply = send(&unscoped, request(Method::POST, path, &[], "")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn links_are_rate_limited_per_client_and_never_logged() {
    let (log, _capture) = Captured::install();
    let n = |value: u16| value.try_into().expect("nonzero");
    let state = Arc::new(namespaced(|config| {
        config.verify_limits = VerifyLimits {
            client_burst: n(2),
            client_period_seconds: n(u16::MAX),
            ..VerifyLimits::default()
        };
        config.recovery_limits = RecoveryLimits {
            client_burst: n(2),
            client_period_seconds: n(u16::MAX),
            ..RecoveryLimits::default()
        };
    }));
    let metrics = Arc::clone(&state.metrics);
    let app = service(shared_router(&state));
    for link in LINKS {
        let from = |peer: &str| {
            from_peer(request(Method::POST, link.path, &[], (link.body)("nope")), ip(peer))
        };
        let mut statuses = Vec::new();
        for peer in ["198.51.100.7", "198.51.100.7", "198.51.100.7", "203.0.113.9"] {
            statuses.push(send(&app, from(peer)).await.status.as_u16());
        }
        assert_eq!(statuses, [400, 400, 429, 400], "{}: per client, not shared", link.path);
        let limited = send(&app, from("198.51.100.7")).await;
        let family = if link.path == VERIFY.path { "verify" } else { "recovery" };
        assert_eq!(
            refusal(&limited),
            serde_json::json!({ "error": format!("{family} rate limited") })
        );
        assert!(limited.headers.contains_key(header::RETRY_AFTER));
        let mut forbidden = request(Method::POST, link.path, &[], (link.body)(link.token));
        forbidden
            .headers_mut()
            .insert("origin", HeaderValue::from_static("https://evil.example.test"));
        assert_eq!(send(&app, forbidden).await.status, StatusCode::FORBIDDEN);
        let reached =
            send(&app, request(Method::POST, link.path, &[], (link.body)(link.token))).await;
        assert_eq!(reached.status, StatusCode::SERVICE_UNAVAILABLE, "a valid token is looked up");
        let counters = metrics.render();
        for (outcome, count) in
            [("invalid", 3), ("throttled", 2), ("forbidden", 1), ("unavailable", 1)]
        {
            let line = format!("{}{{outcome=\"{outcome}\"}} {count}", link.counter);
            assert!(counters.contains(&line), "{line} in {counters}");
        }
        let text = log.text();
        assert_eq!(text.matches(link.log).count(), 7, "{text}");
    }
    let text = log.text();
    for link in LINKS {
        for secret in [link.token, &link.token[5..], PASSWORD] {
            assert!(!text.contains(secret), "{secret} leaked into {text}");
        }
    }
}

#[tokio::test]
async fn password_changes_need_a_session_spend_their_own_budget_and_never_log_passwords() {
    let (log, _capture) = Captured::install();
    let n = |value: u16| value.try_into().expect("nonzero");
    let state = Arc::new(namespaced(|config| {
        config.password_change_limits.global_burst = n(6);
        config.password_change_limits.global_period_seconds = n(u16::MAX);
    }));
    let metrics = Arc::clone(&state.metrics);
    let app = service(shared_router(&state));
    let bearer = [("authorization", BEARER)];
    let pending = || {
        let polls = Arc::new(AtomicUsize::new(0));
        (Body::new(PendingBody(Arc::clone(&polls))), polls)
    };
    // No credential, or an Authorization header that is not one: refused
    // before the body and before the budget, without falling back to a cookie.
    for headers in
        [&[][..], &[("authorization", "Bearer nope"), ("cookie", "strongroom_session_users=x")][..]]
    {
        let (body, polls) = pending();
        let reply = send(&app, request(Method::POST, PASSWORD_PATH, headers, body)).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{headers:?}");
        assert_eq!(refusal(&reply), serde_json::json!({"error": "invalid session"}));
        assert_eq!(polls.load(Ordering::Relaxed), 0);
    }
    let edit = |field: &str, value: serde_json::Value| {
        let mut body: serde_json::Value = serde_json::from_str(&change_body()).expect("body");
        body[field] = value;
        body.to_string()
    };
    for (body, status, expected) in [
        ("{".to_owned(), StatusCode::BAD_REQUEST, "invalid json"),
        (edit("token", "x".into()), StatusCode::BAD_REQUEST, "invalid json"),
        (edit("new_password", 7.into()), StatusCode::BAD_REQUEST, "invalid json"),
        (r#"{"current_password": "x"}"#.to_owned(), StatusCode::BAD_REQUEST, "invalid json"),
        ("x".repeat(MAX_BODY_BYTES + 1), StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
        // A well-formed change looks its session up in the (closed) database.
        (change_body(), StatusCode::SERVICE_UNAVAILABLE, "server busy"),
    ] {
        let reply = send(&app, request(Method::POST, PASSWORD_PATH, &bearer, body.clone())).await;
        assert_eq!(reply.status, status, "{body}");
        assert_eq!(refusal(&reply), serde_json::json!({ "error": expected }), "{body}");
    }
    // Six admitted, then the router-wide budget refuses before the body.
    let (body, polls) = pending();
    let limited = send(&app, request(Method::POST, PASSWORD_PATH, &bearer, body)).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refusal(&limited), serde_json::json!({"error": "password change rate limited"}));
    assert!(limited.headers.contains_key(header::RETRY_AFTER));
    assert_eq!(polls.load(Ordering::Relaxed), 0);
    let mut forbidden = request(Method::POST, PASSWORD_PATH, &bearer, change_body());
    forbidden.headers_mut().insert("origin", HeaderValue::from_static("https://evil.example.test"));
    assert_eq!(send(&app, forbidden).await.status, StatusCode::FORBIDDEN);

    let counters = metrics.render();
    for (outcome, count) in [
        ("invalid_session", 2),
        ("malformed", 5),
        ("unavailable", 1),
        ("throttled", 1),
        ("forbidden", 1),
        ("changed", 0),
    ] {
        let line = format!("strongroom_password_change_total{{outcome=\"{outcome}\"}} {count}");
        assert!(counters.contains(&line), "{line} in {counters}");
    }
    let text = log.text();
    assert_eq!(text.matches("password change decision").count(), 10, "{text}");
    for secret in [PASSWORD, "staple battery", &BEARER[7..], "strongroom_session_users=x"] {
        assert!(!text.contains(secret), "{secret} leaked into {text}");
    }
}
