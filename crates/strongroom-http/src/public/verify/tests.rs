use super::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rama::http::header::{self, HeaderValue};
use rama::http::{Body, Method};
use strongroom_core::config::{Config, VerifyLimits};

use crate::public::admission::VerifyAdmission;
use crate::public::{router, shared_router};
use crate::service;
use crate::test_support::{Captured, Headers, Reply, closed_pool, from_peer, request, send};

const BASE: &str = include_str!("../../../tests/fixtures/config.toml");
const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");
/// Well formed: it reaches the (closed) database.
const TOKEN: &str = "srv1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const PATH: &str = "/accounts/users/verify";

/// Every test request comes from one unknown peer: lift its budget.
fn state() -> PublicState {
    let mut config: Config = format!("{BASE}\n{ACCOUNTS}").parse().expect("namespace config");
    config.verify_limits.client_burst = u16::MAX.try_into().expect("nonzero");
    PublicState::new(closed_pool(), &config).expect("state")
}

/// A first-party confirmation, intent header included.
fn confirming(token: &str) -> Request {
    request(Method::POST, PATH, &[], serde_json::json!({ "token": token }).to_string())
}

fn refusal(reply: &Reply) -> serde_json::Value {
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store", "{}", reply.text());
    assert!(!reply.headers.contains_key(header::SET_COOKIE));
    serde_json::from_str(reply.text()).expect("JSON error")
}

#[tokio::test]
async fn malformed_tokens_are_invalid_without_the_database() {
    let app = service(router(state()));
    for token in [
        "nope",
        &TOKEN[..47],
        &format!("{TOKEN}A"),
        &TOKEN.replacen("srv1_", "sr1_A", 1),
        &TOKEN.replacen("srv1_", "srk1_", 1),
        &TOKEN.replacen("Hh8", "Hh9", 1),
        &format!(" {TOKEN}"),
    ] {
        let reply = send(&app, confirming(token)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{token}");
        assert_eq!(
            refusal(&reply),
            serde_json::json!({"error": "invalid_token", "reason": "invalid"})
        );
    }
    for body in [
        "{".to_owned(),
        r#"{"token": 7}"#.to_owned(),
        format!(r#"{{"token": "{TOKEN}", "next": "/admin"}}"#),
        "{}".to_owned(),
    ] {
        let reply = send(&app, request(Method::POST, PATH, &[], body.clone())).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(refusal(&reply), serde_json::json!({"error": "invalid json"}), "{body}");
    }
    let huge = format!(r#"{{"token": "{}"}}"#, "x".repeat(crate::public::MAX_BODY_BYTES));
    let reply = send(&app, request(Method::POST, PATH, &[], huge)).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    // A well-formed token reaches the (closed) database unaltered.
    let reached = send(&app, confirming(TOKEN)).await;
    assert_eq!(reached.status, StatusCode::SERVICE_UNAVAILABLE, "{}", reached.text());
}

#[tokio::test]
async fn confirmation_takes_the_browser_mutation_policy_and_answers_preflights() {
    let app = service(router(state()));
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
        let polls = Arc::new(AtomicUsize::new(0));
        let body = Body::new(crate::test_support::PendingBody(Arc::clone(&polls)));
        let mut req = request(Method::POST, PATH, headers, body);
        if !intent {
            req.headers_mut().remove("x-strongroom-request");
        }
        if status == StatusCode::SERVICE_UNAVAILABLE {
            // An allowed origin gets as far as the body: give it one.
            req = request(
                Method::POST,
                PATH,
                headers,
                serde_json::json!({ "token": TOKEN }).to_string(),
            );
        }
        let reply = send(&app, req).await;
        assert_eq!(reply.status, status, "{headers:?}");
        if status == StatusCode::FORBIDDEN {
            assert_eq!(polls.load(Ordering::Relaxed), 0, "refused before the body: {headers:?}");
            assert!(!reply.headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        } else {
            assert_eq!(
                reply.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                "https://app.example.test"
            );
        }
    }
    let preflight = send(
        &app,
        request(
            Method::OPTIONS,
            PATH,
            &[
                ("origin", "https://app.example.test"),
                ("access-control-request-method", "POST"),
                ("access-control-request-headers", "content-type, x-strongroom-request"),
            ],
            "",
        ),
    )
    .await;
    assert_eq!(preflight.status, StatusCode::NO_CONTENT);
    assert_eq!(preflight.headers[header::ACCESS_CONTROL_ALLOW_METHODS], "POST");
    // A preflight without the intent header is refused, as for every mutation.
    let bare = send(
        &app,
        request(
            Method::OPTIONS,
            PATH,
            &[("origin", "https://app.example.test"), ("access-control-request-method", "POST")],
            "",
        ),
    )
    .await;
    assert_eq!(bare.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn only_registering_namespaces_confirm_and_only_at_the_exact_path() {
    let app = service(router(state()));
    for (method, path, status) in [
        (Method::POST, "/accounts/admin/verify".to_owned(), StatusCode::NOT_FOUND),
        (Method::POST, "/verify".to_owned(), StatusCode::NOT_FOUND),
        // The 0.2 pre-release GET link is gone, with anything after the path.
        (Method::GET, format!("{PATH}/{TOKEN}"), StatusCode::NOT_FOUND),
        (Method::POST, format!("{PATH}/{TOKEN}"), StatusCode::NOT_FOUND),
        (Method::GET, PATH.to_owned(), StatusCode::METHOD_NOT_ALLOWED),
        (Method::HEAD, PATH.to_owned(), StatusCode::METHOD_NOT_ALLOWED),
        (Method::POST, "/accounts/users/service/registrations".to_owned(), StatusCode::NOT_FOUND),
        (Method::GET, "/accounts/users/service/events".to_owned(), StatusCode::NOT_FOUND),
    ] {
        let reply = send(&app, request(method.clone(), &path, &[], "")).await;
        assert_eq!(reply.status, status, "{method} {path}");
    }
}

#[tokio::test]
async fn confirmations_are_rate_limited_per_client_and_never_logged() {
    let (log, _capture) = Captured::install();
    let mut state = state();
    state.verify = VerifyAdmission::new(VerifyLimits {
        client_burst: 2.try_into().expect("nonzero"),
        client_period_seconds: u16::MAX.try_into().expect("nonzero"),
        ..VerifyLimits::default()
    });
    let state = Arc::new(state);
    let metrics = Arc::clone(&state.metrics);
    let app = service(shared_router(&state));
    let from = |peer: &str| from_peer(confirming("nope"), peer.parse().expect("address"));
    let mut statuses = Vec::new();
    for peer in ["198.51.100.7", "198.51.100.7", "198.51.100.7", "203.0.113.9"] {
        statuses.push(send(&app, from(peer)).await.status.as_u16());
    }
    assert_eq!(statuses, [400, 400, 429, 400], "per client, not shared");
    let limited = send(&app, from("198.51.100.7")).await;
    assert_eq!(refusal(&limited), serde_json::json!({"error": "verify rate limited"}));
    assert!(limited.headers.contains_key(header::RETRY_AFTER));
    let mut forbidden = confirming(TOKEN);
    forbidden.headers_mut().insert("origin", HeaderValue::from_static("https://evil.example.test"));
    assert_eq!(send(&app, forbidden).await.status, StatusCode::FORBIDDEN);
    let reached = send(&app, confirming(TOKEN)).await;
    assert_eq!(
        reached.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "a valid token reaches the database"
    );
    let counters = metrics.render();
    for (outcome, count) in [("invalid", 3), ("throttled", 2), ("forbidden", 1), ("unavailable", 1)]
    {
        let line = format!("strongroom_verify_total{{outcome=\"{outcome}\"}} {count}");
        assert!(counters.contains(&line), "{line} in {counters}");
    }
    let text = log.text();
    assert_eq!(text.matches("verification link confirmed").count(), 7, "{text}");
    for secret in [TOKEN, &TOKEN[5..]] {
        assert!(!text.contains(secret), "{secret} leaked into {text}");
    }
}
