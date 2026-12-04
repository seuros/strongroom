use super::*;
use sqlx::PgPool;
use std::assert_matches;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use crate::service;
use crate::test_support::{Captured, Headers, PendingBody, closed_pool, from_peer, request, send};
use audit::LoginAudit;
use rama::http::Method;
use rama::http::body::Body;
use std::net::IpAddr;
use strongroom_core::auth::session::SessionToken;
use strongroom_core::config::LoginLimits;
use throttle_machines::{GcraParams, KeyedGcra};

const CONFIG: &str = include_str!("../../tests/fixtures/config.toml");

mod load;
mod namespaced;
mod oidc;
mod passkey;
mod token;

/// `(method, uri, headers, body, expected status, expected body)`.
type Case<'a> = (Method, &'a str, Headers<'a>, &'a str, StatusCode, &'a str);

fn state() -> PublicState {
    PublicState::new(closed_pool(), &CONFIG.parse().expect("test config")).expect("public state")
}

#[tokio::test]
async fn oidc_route_is_absent_without_provider_binding() {
    let app = service(router(state()));
    let reply = send(&app, request(Method::POST, "/auth/oidc", &[], "{}")).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn mfa_route_requires_configured_key_and_strict_json() {
    let app = service(router(state()));
    let path = "/auth/mfa";
    let reply = send(&app, request(Method::POST, path, &[], "{")).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    let mut enabled = state();
    enabled.mfa_key = Some(strongroom_core::auth::totp::TotpKey::new(&[7; 32]).expect("key"));
    let app = service(router(enabled));
    let reply = send(&app, request(Method::POST, path, &[], "{")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

fn state_with(edit: impl FnOnce(&mut Config)) -> PublicState {
    let mut config: Config = CONFIG.parse().expect("test config");
    edit(&mut config);
    PublicState::new(closed_pool(), &config).expect("public state")
}

/// One worker, generous client/global budgets, one identity attempt per key.
fn admission_state() -> PublicState {
    state_with(|config| {
        let n = |value: u16| value.try_into().expect("nonzero");
        config.login_limits = LoginLimits {
            max_in_flight: n(1),
            org_max_in_flight: None,
            max_body_readers: n(8),
            client_attempts: n(1),
            client_period_seconds: n(1),
            client_burst: n(u16::MAX),
            client_keys_per_shard: n(64),
            global_attempts: n(1),
            global_period_seconds: n(1),
            global_burst: n(u16::MAX),
            identity_period_seconds: n(u16::MAX),
            identity_burst: n(1),
            identity_keys_per_shard: n(1),
        };
    })
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("address")
}

const LOGIN_BODY: &str = r#"{
    "org_id":"00000000-0000-7000-8000-000000000001",
    "app_id":"00000000-0000-7000-8000-000000000002",
    "identity_kind":"email","identity":"user@example.com","password":"password123"
}"#;

#[tokio::test]
async fn rejects_requests_before_touching_the_database() {
    const MISSING: &str = r#"{"error":"invalid session"}"#;
    const BAD_JSON: &str = r#"{"error":"invalid json"}"#;
    let json = ("content-type", "application/json");
    let oversized = "x".repeat(MAX_BODY_BYTES + 1);
    let nul_identity = LOGIN_BODY.replace("user@example.com", "user\\u0000@example.com");
    let cases: [Case<'_>; 11] = [
        (Method::GET, "/me", &[], "", StatusCode::UNAUTHORIZED, MISSING),
        (
            Method::GET,
            "/me",
            &[("authorization", "Bearer nope")],
            "",
            StatusCode::UNAUTHORIZED,
            MISSING,
        ),
        (
            Method::GET,
            "/me",
            &[("cookie", "strongroom_session=nope")],
            "",
            StatusCode::UNAUTHORIZED,
            MISSING,
        ),
        (Method::DELETE, "/auth/logout", &[], "", StatusCode::NO_CONTENT, ""),
        (Method::POST, "/auth/login", &[json], "{", StatusCode::BAD_REQUEST, BAD_JSON),
        (
            Method::POST,
            "/auth/login",
            &[json],
            r#"{"org_id":"x"}"#,
            StatusCode::BAD_REQUEST,
            BAD_JSON,
        ),
        (
            Method::POST,
            "/auth/login",
            &[json],
            &oversized,
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"request body too large"}"#,
        ),
        (
            Method::POST,
            "/auth/login",
            &[json],
            &nul_identity,
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid login request"}"#,
        ),
        (Method::PUT, "/me", &[], "", StatusCode::METHOD_NOT_ALLOWED, ""),
        (Method::GET, "/auth/login", &[], "", StatusCode::METHOD_NOT_ALLOWED, ""),
        (Method::GET, "/nowhere", &[], "", StatusCode::NOT_FOUND, ""),
    ];

    let app = service(router(state()));
    for (method, uri, headers, body, status, expected) in cases {
        let label = format!("{method} {uri} {headers:?}");
        let reply = send(&app, request(method, uri, headers, body.to_owned())).await;
        assert_eq!(reply.status, status, "{label}");
        assert_eq!(reply.text(), expected, "{label}");
    }
}

#[tokio::test]
async fn browser_policy_rejects_before_body_work_and_exposes_only_trusted_cors() {
    let app = service(router(state()));
    for (method, path, origin) in [
        (Method::POST, "/auth/login", None),
        (Method::POST, "/auth/rotate", None),
        (Method::DELETE, "/auth/logout", None),
        (Method::POST, "/auth/login", Some("https://evil.example.test")),
        (Method::DELETE, "/auth/logout", Some("null")),
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let mut req = request(method, path, &[], Body::new(PendingBody(Arc::clone(&polls))));
        if let Some(origin) = origin {
            req.headers_mut().insert(header::ORIGIN, HeaderValue::from_static(origin));
        } else {
            req.headers_mut().remove(browser::INTENT_HEADER);
        }
        let denied = send(&app, req).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        assert_eq!(polls.load(Ordering::Relaxed), 0);
        assert_eq!(denied.headers[header::CACHE_CONTROL], "no-store");
        assert!(!denied.headers.contains_key(header::SET_COOKIE));
        assert!(!denied.headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }
    let trusted = send(
        &app,
        request(Method::POST, "/auth/login", &[("origin", "https://app.example.test")], "{"),
    )
    .await;
    assert_eq!(trusted.status, StatusCode::BAD_REQUEST);
    assert_eq!(trusted.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example.test");
    let preflight = send(
        &app,
        request(
            Method::OPTIONS,
            "/auth/login",
            &[
                ("origin", "https://app.example.test"),
                ("access-control-request-method", "POST"),
                ("access-control-request-headers", "x-strongroom-request, content-type"),
            ],
            "",
        ),
    )
    .await;
    assert_eq!(preflight.status, StatusCode::NO_CONTENT);
    assert_eq!(preflight.headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
    assert!(!preflight.headers.contains_key(header::SET_COOKIE));
}

#[test]
fn login_body_borrows_unescaped_strings() {
    let raw = br#"{
        "org_id": "00000000-0000-7000-8000-000000000001",
        "app_id": "00000000-0000-7000-8000-000000000002",
        "identity_kind": "email",
        "identity": "user@example.com",
        "password": "pa\"ss"
    }"#;
    let body = LoginBody::decode(raw, None).expect("login body");
    assert_matches!(body.identity, Cow::Borrowed("user@example.com"));
    assert_matches!(&body.password, Cow::Owned(password) if password == "pa\"ss");

    let request = body.request();
    assert_eq!(request.org_id, Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001));
    assert_eq!((request.identity_kind, request.password), ("email", "pa\"ss"));
}

#[test]
fn login_bodies_are_validated_at_the_boundary() {
    let named = Some(strongroom_core::auth::session::SessionScope {
        org_id: Uuid::nil(),
        app_id: Uuid::max(),
        unverified_grace: strongroom_core::config::UnverifiedGrace::NONE,
    });
    let edit = |field: &str, value: serde_json::Value| {
        let mut body: serde_json::Value = serde_json::from_str(LOGIN_BODY).expect("payload");
        body[field] = value;
        body.to_string()
    };
    let namespaced = r#"{"identity_kind":"email","identity":"a@b","password":"x"}"#;
    let cases = [
        (edit("ignored", true.into()), None, "invalid json"),
        (edit("identity", "user\u{0}@example.com".into()), None, "invalid login request"),
        (edit("identity_kind", "em\u{0}ail".into()), None, "invalid login request"),
        (namespaced.replace("a@b", "a\\u0000b"), named, "invalid login request"),
        (namespaced.replace(r#""x"}"#, r#""x","org_id":"x"}"#), named, "invalid json"),
    ];
    for (raw, scope, message) in cases {
        let error = LoginBody::decode(raw.as_bytes(), scope).err();
        assert_matches!(
            error,
            Some(ApiError::Rejected(StatusCode::BAD_REQUEST, found)) if found == message,
            "{raw}"
        );
    }
    let nul_password = edit("password", "pa\u{0}ss".into());
    assert!(LoginBody::decode(nul_password.as_bytes(), None).is_ok(), "hashing handles NUL");
}

#[test]
fn responses_render_rfc3339_expiry() {
    let expires_at = Timestamp::from_second(784_111_777).expect("timestamp");
    let login = LoginResult {
        session_id: Uuid::nil(),
        user_id: Uuid::max(),
        expires_at,
        token: "sr1_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".parse().expect("token"),
        identity_verified: false,
    };
    assert_eq!(
        serde_json::to_string(&LoginResponse::from(&login)).expect("serialize"),
        r#"{"session_id":"00000000-0000-0000-0000-000000000000","user_id":"ffffffff-ffff-ffff-ffff-ffffffffffff","expires_at":"1994-11-06T08:49:37Z","identity_verified":false}"#,
    );
    let debug = format!("{login:?}");
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("sr1_"));
}

#[test]
fn admission_keys_follow_identity_scope_without_retaining_plaintext() {
    let mut body: LoginBody<'_> = serde_json::from_str(LOGIN_BODY).expect("body");
    let key = body.admission_key();
    body.app_id = Uuid::max();
    body.password = Cow::Borrowed("another password");
    assert_eq!(key, body.admission_key(), "app/password cannot reset the budget");
    body.org_id = Uuid::max();
    assert_ne!(key, body.admission_key());

    body.org_id = Uuid::nil();
    body.identity_kind = Cow::Borrowed("ab");
    body.identity = Cow::Borrowed("c");
    let separated = body.admission_key();
    body.identity_kind = Cow::Borrowed("a");
    body.identity = Cow::Borrowed("bc");
    assert_ne!(separated, body.admission_key(), "fields must be length-prefixed");
    let lowercase = body.admission_key();
    body.identity = Cow::Borrowed("BC");
    assert_ne!(lowercase, body.admission_key(), "no database-inconsistent folding");
}

#[tokio::test]
async fn global_budget_refuses_before_polling_body_and_does_not_block_logout() {
    let mut state = admission_state();
    state.login.global = KeyedGcra::new(GcraParams::from_rate(1.0 / 3600.0, 1));
    let app = service(router(state));
    let invalid = send(&app, request(Method::POST, "/auth/login", &[], "{")).await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    let polls = Arc::new(AtomicUsize::new(0));
    let denied = send(
        &app,
        request(Method::POST, "/auth/login", &[], Body::new(PendingBody(Arc::clone(&polls)))),
    )
    .await;
    assert_eq!(denied.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(polls.load(Ordering::Relaxed), 0);
    assert_eq!(denied.headers[header::CACHE_CONTROL], "no-store");
    assert!(!denied.headers.contains_key(header::SET_COOKIE));
    let logout = send(&app, request(Method::DELETE, "/auth/logout", &[], "")).await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn identity_budget_refuses_before_database_even_if_app_or_password_changes() {
    let state = admission_state();
    let body: LoginBody<'_> = serde_json::from_str(LOGIN_BODY).expect("body");
    state.login.check_identity(&body).expect("first attempt");
    let app = service(router(state));
    let mut changed: serde_json::Value = serde_json::from_str(LOGIN_BODY).expect("payload");
    changed["app_id"] = Uuid::max().to_string().into();
    changed["password"] = "different".into();
    let denied = send(&app, request(Method::POST, "/auth/login", &[], changed.to_string())).await;
    assert_eq!(denied.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(denied.text(), r#"{"error":"login rate limited"}"#);
    assert!(denied.headers.contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn full_identity_store_fails_closed_without_resetting_existing_budget() {
    let mut state = admission_state();
    // One shard makes collision/capacity behavior deterministic in this test.
    state.login.identities = KeyedGcra::with_hasher(
        state.login.identities.params(),
        std::num::NonZeroUsize::MIN,
        std::hash::RandomState::new(),
    )
    .max_keys_per_shard(1);
    let body: LoginBody<'_> = serde_json::from_str(LOGIN_BODY).expect("body");
    state.login.check_identity(&body).expect("first attempt");
    let state = Arc::new(state);
    for identity in ["new", "different", "user@example.com"] {
        let mut payload: serde_json::Value = serde_json::from_str(LOGIN_BODY).expect("payload");
        payload["identity"] = identity.into();
        let result =
            attempt(&state, request(Method::POST, "/auth/login", &[], payload.to_string())).await;
        assert_matches!(result, Err(ApiError::Throttled(admission::Limiter::Identity, _)));
        assert_eq!(state.login.identities.len(), 1);
    }
}

#[tokio::test]
async fn configured_key_bound_applies_to_real_identity_hashes() {
    let state = admission_state();
    let mut body: LoginBody<'_> = serde_json::from_str(LOGIN_BODY).expect("body");
    let mut admitted = 0;
    for index in 0..1000 {
        body.identity = format!("spray-{index}@example.com").into();
        if state.login.check_identity(&body).is_ok() {
            admitted += 1;
        }
        assert!(state.login.identities.len() <= 16, "16 shards, one key each");
    }
    assert!((1..=16).contains(&admitted));
    let debug = format!("{state:?}");
    assert!(!debug.contains("spray-"));
    assert!(!debug.contains("password123"));
}

/// Runs the login handler alone, as the router would for `req`.
async fn attempt(state: &PublicState, req: Request) -> Result<Response, ApiError> {
    let mut audit = LoginAudit::new("", state.clients.resolve(&req));
    login(state, &state.accounts[0], req, &mut audit).await
}

/// Polls `future` once, so it parks wherever it first waits.
async fn park<F: Future + Unpin>(future: &mut F) {
    std::future::poll_fn(|cx| {
        assert!(Pin::new(&mut *future).poll(cx).is_pending(), "expected to park");
        Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn slow_bodies_hold_reader_slots_and_cannot_starve_other_clients() {
    let mut state = admission_state();
    state.login.clients = KeyedGcra::new(GcraParams::from_rate(1.0 / 3600.0, 3));
    let state = Arc::new(state);
    let slow = |peer: &str, polls: &Arc<AtomicUsize>| {
        let body = Body::new(PendingBody(Arc::clone(polls)));
        from_peer(request(Method::POST, "/auth/login", &[], body), ip(peer))
    };
    let polls = Arc::new(AtomicUsize::new(0));
    let mut parked = Vec::new();
    for _ in 0..3 {
        let mut pending = Box::pin(attempt(&state, slow("198.51.100.66", &polls)));
        park(&mut pending).await;
        parked.push(pending);
    }
    assert!(polls.load(Ordering::Relaxed) >= 3, "every admitted slow body is being read");
    assert_eq!(state.login.readers.available_permits(), 5);
    assert_eq!(state.login.workers.available_permits(), 1, "body reads hold no work slot");

    let unpolled = Arc::new(AtomicUsize::new(0));
    let more = attempt(&state, slow("198.51.100.66", &unpolled)).await;
    assert_matches!(more, Err(ApiError::Throttled(admission::Limiter::Client, _)));
    assert_eq!(unpolled.load(Ordering::Relaxed), 0, "refused before reading the body");

    // Another client gets the work slot and reaches the (closed) database.
    let other = from_peer(request(Method::POST, "/auth/login", &[], LOGIN_BODY), ip("203.0.113.7"));
    let reached = attempt(&state, other).await;
    assert_matches!(reached, Err(ApiError::Overloaded(_)), "admitted past every budget");
    assert_eq!(state.login.workers.available_permits(), 1);

    drop(parked);
    assert_eq!(state.login.readers.available_permits(), 8, "cancellation frees readers");
    for body in ["{".to_owned(), "x".repeat(MAX_BODY_BYTES + 1)] {
        let req = from_peer(request(Method::POST, "/auth/login", &[], body), ip("203.0.113.7"));
        assert!(attempt(&state, req).await.is_err());
        assert_eq!(state.login.readers.available_permits(), 8);
        assert_eq!(state.login.workers.available_permits(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn a_stalled_body_is_cut_off_after_the_body_deadline() {
    let state = Arc::new(admission_state());
    let polls = Arc::new(AtomicUsize::new(0));
    let stalled = request(Method::POST, "/auth/login", &[], Body::new(PendingBody(polls)));
    let started = tokio::time::Instant::now();
    let refused = attempt(&state, stalled).await;
    assert_matches!(refused, Err(ApiError::Rejected(StatusCode::BAD_REQUEST, _)));
    assert_eq!(started.elapsed(), BODY_TIMEOUT);
    assert!(BODY_TIMEOUT <= Duration::from_secs(2));
    assert_eq!(state.login.readers.available_permits(), 8);
}

#[tokio::test]
async fn session_endpoints_share_a_bound_and_never_queue() {
    let state = Arc::new(state_with(|config| {
        config.server.max_session_requests = 2.try_into().expect("nonzero");
    }));
    let app = service(shared_router(&state));
    let held = state.session_slots.try_acquire_many(2).expect("occupy every slot");
    for (method, path) in
        [(Method::GET, "/me"), (Method::POST, "/auth/rotate"), (Method::DELETE, "/auth/logout")]
    {
        let reply = send(&app, request(method.clone(), path, &[], "")).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{method} {path}");
        assert_eq!(reply.text(), r#"{"error":"server busy"}"#);
        assert_eq!(reply.headers[header::RETRY_AFTER], "1");
    }
    let login = send(&app, request(Method::POST, "/auth/login", &[], "{")).await;
    assert_eq!(login.status, StatusCode::BAD_REQUEST, "logins have their own admission");
    drop(held);
    let me = send(&app, request(Method::GET, "/me", &[], "")).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(state.session_slots.available_permits(), 2);
}

#[tokio::test]
async fn rotation_spends_client_and_session_budgets_before_the_database() {
    let n = |value: u16| value.try_into().expect("nonzero");
    let state = state_with(|config| {
        config.rotation_limits.session_burst = n(2);
        config.rotation_limits.session_period_seconds = n(u16::MAX);
        config.rotation_limits.client_burst = n(5);
        config.rotation_limits.client_period_seconds = n(u16::MAX);
    });
    let metrics = state.metrics();
    let app = service(router(state));
    let token = || {
        let token = SessionToken::generate().expect("token");
        format!("Bearer {}", token.expose().as_str())
    };
    let rotating = |bearer: &str, peer: &str| {
        from_peer(request(Method::POST, "/auth/rotate", &[("authorization", bearer)], ""), ip(peer))
    };
    // One token: twice to the (closed) database, then refused before it.
    let first = token();
    let same = statuses(&app, (0..3).map(|_| rotating(&first, "198.51.100.7"))).await;
    assert_eq!(same, [503, 503, 429], "per presented token");
    let refused = send(&app, rotating(&first, "203.0.113.9")).await;
    assert_eq!(refused.text(), r#"{"error":"rotation rate limited"}"#);
    assert!(refused.headers.contains_key(header::RETRY_AFTER));
    // Fresh tokens from the first client spend its own budget: five in all.
    let fresh = statuses(&app, (0..3).map(|_| rotating(&token(), "198.51.100.7"))).await;
    assert_eq!(fresh, [503, 503, 429], "per client");
    // A missing or malformed credential is refused before any budget.
    let unknown = send(&app, rotating("Bearer nope", "198.51.100.7")).await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert!(metrics.render().contains("strongroom_rotations_rate_limited_total 3"));
}

#[tokio::test]
async fn login_decisions_are_logged_and_counted_without_credentials() {
    let (log, _capture) = Captured::install();

    let state = admission_state();
    let metrics = state.metrics();
    let app = service(router(state));
    let from = |body: &str, headers: Headers<'_>| {
        from_peer(
            request(Method::POST, "/auth/login", headers, body.to_owned()),
            ip("198.51.100.66"),
        )
    };
    let evil = [("origin", "https://evil.example.test")];
    let statuses = statuses(
        &app,
        [from("{", &[]), from(LOGIN_BODY, &[]), from(LOGIN_BODY, &[]), from(LOGIN_BODY, &evil)],
    )
    .await;
    assert_eq!(statuses, [400, 503, 429, 403]);

    let text = log.text();
    let lines: Vec<_> = text.lines().filter(|line| line.contains("login decision")).collect();
    assert_eq!(lines.len(), 4, "{text}");
    for (line, outcome) in
        lines.iter().zip(["invalid", "unavailable", "throttled_identity", "forbidden"])
    {
        assert!(line.contains(" INFO strongroom::login: "), "{line}");
        assert!(line.contains(&format!("outcome={outcome} ")), "{line}");
        assert!(line.contains(" client=198.51.100.66 peer=-"), "{line}");
    }
    assert!(
        lines[0].contains("reason=invalid json") && lines[0].contains("identity=-"),
        "{}",
        lines[0]
    );
    let scoped =
        "org_id=00000000-0000-7000-8000-000000000001 app_id=00000000-0000-7000-8000-000000000002";
    assert!(lines[1].contains(scoped), "{}", lines[1]);
    let tag = |line: &str| {
        line.split("identity=").nth(1).and_then(|rest| rest.get(..16)).map(str::to_owned)
    };
    assert_eq!(tag(lines[1]), tag(lines[2]), "one identity, one tag");
    assert!(tag(lines[1]).is_some_and(|tag| tag.bytes().all(|b| b.is_ascii_hexdigit())));
    for secret in ["password123", "user@example.com", "sr1_", "strongroom_session"] {
        assert!(!text.contains(secret), "{secret} leaked into {text}");
    }
    let counters = metrics.render();
    for outcome in ["invalid", "unavailable", "throttled_identity", "forbidden"] {
        let line = format!("strongroom_login_total{{outcome=\"{outcome}\"}} 1");
        assert!(counters.contains(&line), "{line} in {counters}");
    }
}

#[tokio::test]
async fn junk_from_one_client_does_not_spend_another_clients_budget() {
    let mut state = admission_state();
    state.login.clients = KeyedGcra::new(GcraParams::from_rate(1.0 / 3600.0, 3));
    let app = service(router(state));
    let junk = |peer: &str| from_peer(request(Method::POST, "/auth/login", &[], "{"), ip(peer));
    let flood = statuses(&app, (0..23).map(|_| junk("198.51.100.66"))).await;
    assert_eq!(flood[..3], [400; 3]);
    assert_eq!(flood[3..], [429; 20]);
    let others = [junk("203.0.113.7"), junk("2001:db8:1:2::1")];
    assert_eq!(statuses(&app, others).await, [400, 400]);
}

#[tokio::test]
async fn forwarded_for_is_only_believed_from_trusted_proxies() {
    let mut state = state_with(|config| {
        config.server.trusted_proxies =
            vec![strongroom_core::config::TrustedProxy::new("10.0.0.0/8").expect("block")];
    });
    state.login.clients = KeyedGcra::new(GcraParams::from_rate(1.0 / 3600.0, 2));
    let app = service(router(state));
    let junk = |peer: &str, forwarded: &str| {
        let req = request(Method::POST, "/auth/login", &[("x-forwarded-for", forwarded)], "{");
        from_peer(req, ip(peer))
    };
    // An untrusted peer cannot mint fresh budgets by rotating the header.
    let rotating = (0..4).map(|n| junk("198.51.100.66", &format!("192.0.2.{n}")));
    assert_eq!(statuses(&app, rotating).await, [400, 400, 429, 429]);
    // Behind a trusted proxy, each forwarded client has its own budget.
    let same = (0..3).map(|_| junk("10.0.0.2", "192.0.2.10"));
    assert_eq!(statuses(&app, same).await, [400, 400, 429]);
    assert_eq!(statuses(&app, [junk("10.0.0.2", "192.0.2.11")]).await, [400]);
}

async fn statuses(
    app: &impl rama::Service<Request, Output = Response, Error = std::convert::Infallible>,
    requests: impl IntoIterator<Item = Request>,
) -> Vec<u16> {
    let mut statuses = Vec::new();
    for req in requests {
        statuses.push(send(app, req).await.status.as_u16());
    }
    statuses
}

async fn drop_schema(pool: &PgPool, schema: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(pool)
        .await
        .expect("drop schema");
}

async fn prepared_database() -> (Config, PgPool, String) {
    let mut config: Config = CONFIG.parse().expect("config");
    config.database.max_connections = 4;
    prepared_database_with(config).await
}

/// Tags this run's sessions so cleanup can find whatever an aborted run left.
fn application_name(config: &Config) -> String {
    format!("strongroom_test_{}", config.database.schema)
}

async fn prepared_database_with(mut config: Config) -> (Config, PgPool, String) {
    // The clock alone collides between parallel tests (microsecond resolution
    // on some platforms): add a process-wide sequence number.
    static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
    config.database.schema = strongroom_core::config::SchemaName::new(format!(
        "strongroom_http_it_{}_{}",
        Timestamp::now().as_nanosecond(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ))
    .expect("schema");
    let url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable database URL");
    let separator = if url.contains('?') { '&' } else { '?' };
    config.database.url = format!("{url}{separator}application_name={}", application_name(&config));
    let pool = strongroom_core::db::pool::connect(&config.database).await.expect("connect");
    strongroom_core::db::migrations::run(&pool, &config.database.schema).await.expect("migrate");
    let hash = strongroom_core::auth::password::hash_password("password123").await.expect("hash");
    let (org_id, app_id, _user_id): (Uuid, Uuid, Uuid) = sqlx::query_as(
        "WITH org AS (
             INSERT INTO orgs (name) VALUES ('HTTP test org') RETURNING id
         ), principal AS (
             INSERT INTO users DEFAULT VALUES RETURNING id
         ), app AS (
             INSERT INTO apps (org_id, name, state)
             SELECT org.id, 'HTTP test app', 'Active' FROM org RETURNING id
         ), membership AS (
             INSERT INTO accounts (user_id, org_id, state)
             SELECT principal.id, org.id, 'Active' FROM principal, org
         ), granted AS (
             INSERT INTO app_grants (user_id, app_id, state)
             SELECT principal.id, app.id, 'Granted' FROM principal, app
         ), ident AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             SELECT org.id, principal.id, 'email', 'user@example.com', 'Verified'
             FROM org, principal RETURNING id, user_id
         ), credential AS (
             INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
             SELECT user_id, id, 'password', 'Active', $1 FROM ident
         )
         SELECT org.id, app.id, principal.id FROM org, app, principal",
    )
    .bind(hash)
    .fetch_one(&pool)
    .await
    .expect("seed independent project");
    let body = serde_json::json!({
        "org_id": org_id, "app_id": app_id, "identity_kind": "email",
        "identity": "user@example.com", "password": "password123",
    })
    .to_string();
    (config, pool, body)
}

fn cookie_pair(reply: &crate::test_support::Reply) -> &str {
    let cookie = &reply.headers[header::SET_COOKIE];
    assert!(cookie.is_sensitive());
    cookie.to_str().expect("cookie header").split(';').next().expect("cookie pair")
}

fn public_session_id(reply: &crate::test_support::Reply) -> Uuid {
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    assert!(!reply.text().contains("sr1_"));
    let metadata: serde_json::Value = serde_json::from_str(reply.text()).expect("public metadata");
    metadata["session_id"].as_str().expect("public ID").parse().expect("UUID")
}

async fn denied_browser_mutations_preserve_session(
    app: &impl rama::Service<Request, Output = Response, Error = std::convert::Infallible>,
    pool: &PgPool,
    cookie: &str,
    token: &SessionToken,
) {
    let before: (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
            .fetch_one(pool)
            .await
            .expect("snapshot");
    for (method, path) in [(Method::POST, "/auth/rotate"), (Method::DELETE, "/auth/logout")] {
        for origin in ["https://evil.example.test", "null"] {
            let denied = send(
                app,
                request(method.clone(), path, &[("cookie", cookie), ("origin", origin)], ""),
            )
            .await;
            assert_eq!(denied.status, StatusCode::FORBIDDEN);
            assert!(!denied.headers.contains_key(header::SET_COOKIE));
            assert!(!denied.headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
            load_session(pool, token).await.expect("origin denial preserves live token");
        }
    }
    let after: (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
            .fetch_one(pool)
            .await
            .expect("snapshot");
    assert_eq!(before, after, "browser refusals must not mutate sessions or audit");
    let trusted = send(
        app,
        request(
            Method::GET,
            "/me",
            &[("cookie", cookie), ("origin", "https://app.example.test")],
            "",
        ),
    )
    .await;
    public_session_id(&trusted);
    assert!(!trusted.headers.contains_key(header::SET_COOKIE));
    assert_eq!(trusted.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example.test");
    assert_eq!(trusted.headers[header::ACCESS_CONTROL_ALLOW_CREDENTIALS], "true");
}

async fn explicit_rotation(
    app: &impl rama::Service<Request, Output = Response, Error = std::convert::Infallible>,
    pool: &PgPool,
    initial_id: Uuid,
    cookie: &str,
    token: &SessionToken,
) -> (Uuid, String) {
    let mut missing_intent = request(Method::POST, "/auth/rotate", &[("cookie", cookie)], "");
    missing_intent.headers_mut().remove("x-strongroom-request");
    let denied = send(app, missing_intent).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    assert!(!denied.headers.contains_key(header::SET_COOKIE));
    load_session(pool, token).await.expect("denial preserves token");
    let rotated = send(
        app,
        request(
            Method::POST,
            "/auth/rotate",
            &[("cookie", cookie), ("origin", "https://app.example.test")],
            "",
        ),
    )
    .await;
    assert_eq!(rotated.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example.test");
    let id = public_session_id(&rotated);
    assert_ne!(id, initial_id);
    let replacement = cookie_pair(&rotated).to_owned();
    assert_ne!(replacement, cookie);
    assert!(load_session(pool, token).await.is_err());
    (id, replacement)
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_http_session_lifecycle_keeps_secrets_out_of_metadata() {
    let (config, pool, body) = prepared_database().await;
    for rotate in [false, true] {
        let app = service(router(PublicState::new(pool.clone(), &config).expect("state")));
        let login = send(
            &app,
            request(
                Method::POST,
                "/auth/login",
                &[("content-type", "application/json")],
                body.clone(),
            ),
        )
        .await;
        let initial_id = public_session_id(&login);
        let initial_cookie = cookie_pair(&login).to_owned();
        let initial_token: SessionToken =
            initial_cookie.split_once('=').expect("cookie").1.parse().expect("secret token");
        denied_browser_mutations_preserve_session(&app, &pool, &initial_cookie, &initial_token)
            .await;
        let stored: Vec<u8> = sqlx::query_scalar("SELECT token_digest FROM sessions WHERE id = $1")
            .bind(initial_id)
            .fetch_one(&pool)
            .await
            .expect("stored digest");
        assert_eq!(stored.as_slice(), &initial_token.digest().as_bytes()[..]);

        // Even with a valid cookie, an explicit public UUID cannot authenticate.
        let uuid_bearer = format!("Bearer {initial_id}");
        let denied = send(
            &app,
            request(
                Method::GET,
                "/me",
                &[("authorization", &uuid_bearer), ("cookie", &initial_cookie)],
                "",
            ),
        )
        .await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        assert_eq!(denied.text(), r#"{"error":"invalid session"}"#);
        assert_eq!(denied.headers[header::CACHE_CONTROL], "no-store");

        let me = send(&app, request(Method::GET, "/me", &[("cookie", &initial_cookie)], "")).await;
        assert_eq!(public_session_id(&me), initial_id, "GET is read-only");
        assert!(!me.headers.contains_key(header::SET_COOKIE));
        load_session(&pool, &initial_token).await.expect("GET does not retire the token");
        let (active_id, active_cookie) = if rotate {
            explicit_rotation(&app, &pool, initial_id, &initial_cookie, &initial_token).await
        } else {
            (initial_id, initial_cookie)
        };
        let active_token: SessionToken =
            active_cookie.split_once('=').expect("cookie").1.parse().expect("active token");

        // Invalid explicit Authorization may clear a cookie, but must not select
        // that cookie's credential and revoke its session as a fallback.
        let invalid_logout = send(
            &app,
            request(
                Method::DELETE,
                "/auth/logout",
                &[("authorization", "Bearer invalid"), ("cookie", &active_cookie)],
                "",
            ),
        )
        .await;
        assert_eq!(invalid_logout.status, StatusCode::NO_CONTENT);
        assert!(cookie_pair(&invalid_logout).ends_with('='));
        load_session(&pool, &active_token).await.expect("invalid logout did not revoke cookie");

        for _ in 0..2 {
            let logout = send(
                &app,
                request(Method::DELETE, "/auth/logout", &[("cookie", &active_cookie)], ""),
            )
            .await;
            assert_eq!(logout.status, StatusCode::NO_CONTENT);
            assert_eq!(logout.headers[header::CACHE_CONTROL], "no-store");
            assert!(cookie_pair(&logout).ends_with('='));
            assert!(logout.body.is_empty());
        }
        let denied =
            send(&app, request(Method::GET, "/me", &[("cookie", &active_cookie)], "")).await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        assert_eq!(denied.text(), r#"{"error":"invalid session"}"#);
        let revocations: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM events WHERE subject_id = $1 AND event_type = 'Revoke'",
        )
        .bind(active_id)
        .fetch_one(&pool)
        .await
        .expect("logout audit");
        assert_eq!(revocations, 1);
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

/// Logs in and returns the issued cookie pair and its bearer token.
async fn established(
    app: &impl rama::Service<Request, Output = Response, Error = std::convert::Infallible>,
    body: &str,
    headers: Headers<'_>,
) -> (String, SessionToken) {
    let login = send(app, request(Method::POST, "/auth/login", headers, body.to_owned())).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let cookie = cookie_pair(&login).to_owned();
    let token = cookie.split_once('=').expect("cookie").1.parse().expect("token");
    (cookie, token)
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_http_credentials_the_response_replaces_are_revoked_server_side() {
    let (config, pool, body) = prepared_database().await;
    let app = service(router(PublicState::new(pool.clone(), &config).expect("state")));

    // A login that replaces the cookie it was sent must end that cookie's
    // session: the client cannot present it again, and nobody else should.
    let (first, first_token) = established(&app, &body, &[]).await;
    let mut wrong: serde_json::Value = serde_json::from_str(&body).expect("payload");
    wrong["password"] = "incorrect".into();
    let refused =
        send(&app, request(Method::POST, "/auth/login", &[("cookie", &first)], wrong.to_string()))
            .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    load_session(&pool, &first_token).await.expect("a failed login must not end a session");
    let (second, second_token) = established(&app, &body, &[("cookie", &first)]).await;
    assert_ne!(second, first);
    assert_matches!(
        load_session(&pool, &first_token).await,
        Err(strongroom_core::Error::Auth(strongroom_core::AuthError::SessionNotFound)),
        "the replaced cookie's session must be revoked"
    );
    load_session(&pool, &second_token).await.expect("the issued session authenticates");

    // A bearer logout clears the cookie, so it must revoke the cookie's own
    // session too instead of leaving it live with no way to present it.
    let (third, third_token) = established(&app, &body, &[]).await;
    let bearer = format!("Bearer {}", second_token.expose().as_str());
    let logout = send(
        &app,
        request(
            Method::DELETE,
            "/auth/logout",
            &[("authorization", &bearer), ("cookie", &third)],
            "",
        ),
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert!(cookie_pair(&logout).ends_with('='));
    for (token, label) in [(&second_token, "bearer"), (&third_token, "cookie")] {
        assert_matches!(
            load_session(&pool, token).await,
            Err(strongroom_core::Error::Auth(strongroom_core::AuthError::SessionNotFound)),
            "the {label} credential survived a logout that cleared it"
        );
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_http_rotation_is_throttled_with_a_retry_after() {
    let (mut config, pool, body) = prepared_database().await;
    config.sessions.min_rotation_interval = 60;
    let app = service(router(PublicState::new(pool.clone(), &config).expect("state")));
    let (cookie, token) = established(&app, &body, &[]).await;
    let throttled =
        send(&app, request(Method::POST, "/auth/rotate", &[("cookie", &cookie)], "")).await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(throttled.text(), r#"{"error":"rotation rate limited"}"#);
    let retry_after = throttled.headers[header::RETRY_AFTER].to_str().expect("delay");
    assert!((1..=60).contains(&retry_after.parse::<u32>().expect("integer")), "{retry_after}");
    assert_eq!(throttled.headers[header::CACHE_CONTROL], "no-store");
    assert!(!throttled.headers.contains_key(header::SET_COOKIE));
    // A throttled rotation changes nothing: the session is still usable.
    load_session(&pool, &token).await.expect("throttling keeps the presented session");
    let sessions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions").fetch_one(&pool).await.expect("rows");
    assert_eq!(sessions, 1);
    assert!(
        PublicState::new(pool.clone(), &config)
            .expect("state")
            .metrics()
            .render()
            .contains("strongroom_rotations_throttled_total 0"),
        "a fresh router starts its own counters",
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_http_login_refusals_do_not_disclose_account_status() {
    let (config, pool, body) = prepared_database().await;
    let app = service(router(PublicState::new(pool.clone(), &config).expect("state")));
    let cases = [
        ("SELECT 1", "SELECT 1", "missing@example.com", "password123"),
        ("SELECT 1", "SELECT 1", "user@example.com", "wrong"),
        ("SELECT 1", "SELECT 1", "user@example.com", ""),
        (
            "UPDATE apps SET state = 'Disabled'",
            "UPDATE apps SET state = 'Active'",
            "user@example.com",
            "password123",
        ),
        (
            "UPDATE accounts SET state = 'Suspended'",
            "UPDATE accounts SET state = 'Active'",
            "user@example.com",
            "password123",
        ),
        (
            "UPDATE app_grants SET state = 'Revoked'",
            "UPDATE app_grants SET state = 'Granted'",
            "user@example.com",
            "password123",
        ),
        (
            "UPDATE identities SET state = 'Disabled'",
            "UPDATE identities SET state = 'Verified'",
            "user@example.com",
            "password123",
        ),
        (
            "UPDATE credentials SET state = 'Revoked'",
            "UPDATE credentials SET state = 'Active'",
            "user@example.com",
            "password123",
        ),
    ];
    for (change, restore, identity, password) in cases {
        sqlx::query(change).execute(&pool).await.expect("change access");
        let mut payload: serde_json::Value = serde_json::from_str(&body).expect("login payload");
        payload["identity"] = identity.into();
        payload["password"] = password.into();
        let reply = send(
            &app,
            request(
                Method::POST,
                "/auth/login",
                &[("content-type", "application/json")],
                payload.to_string(),
            ),
        )
        .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.text(), r#"{"error":"invalid credentials"}"#);
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
        assert!(!reply.headers.contains_key(header::SET_COOKIE));
        sqlx::query(restore).execute(&pool).await.expect("restore access");
    }
    let counts: (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
            .fetch_one(&pool)
            .await
            .expect("no denied-login mutations");
    assert_eq!(counts, (0, 0));
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_http_login_admission_does_not_issue_or_audit_denied_attempts() {
    let (mut config, pool, body) = prepared_database().await;
    config.login_limits.identity_burst = 1.try_into().expect("nonzero");
    config.login_limits.identity_period_seconds = u16::MAX.try_into().expect("nonzero");
    // Exercise both an admitted refusal and an admitted success. Each independent
    // router starts with a fresh budget, as it would after a daemon restart.
    for valid_password in [false, true] {
        let app = service(router(PublicState::new(pool.clone(), &config).expect("state")));
        let mut payload: serde_json::Value = serde_json::from_str(&body).expect("payload");
        if !valid_password {
            payload["password"] = "incorrect".into();
        }
        let first =
            send(&app, request(Method::POST, "/auth/login", &[], payload.to_string())).await;
        assert_eq!(
            first.status,
            if valid_password { StatusCode::OK } else { StatusCode::UNAUTHORIZED }
        );
        let before = login_mutation_counts(&pool).await;
        // A correct password still cannot bypass an exhausted identity budget.
        let denied = send(&app, request(Method::POST, "/auth/login", &[], body.clone())).await;
        assert_eq!(denied.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(denied.text(), r#"{"error":"login rate limited"}"#);
        assert_eq!(denied.headers[header::CACHE_CONTROL], "no-store");
        assert!(!denied.headers.contains_key(header::SET_COOKIE));
        assert_eq!(login_mutation_counts(&pool).await, before);
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_http_email_spellings_share_one_identity_budget() {
    let (mut config, pool, body) = prepared_database().await;
    config.login_limits.identity_burst = 1.try_into().expect("nonzero");
    config.login_limits.identity_period_seconds = u16::MAX.try_into().expect("nonzero");
    let app = service(router(PublicState::new(pool.clone(), &config).expect("state")));
    let first = send(&app, request(Method::POST, "/auth/login", &[], body.clone())).await;
    assert_eq!(first.status, StatusCode::OK);
    for spelling in [" user@example.com", "USER@example.com", "User@Example.COM\t"] {
        let mut payload: serde_json::Value = serde_json::from_str(&body).expect("payload");
        payload["identity"] = spelling.into();
        let variant =
            send(&app, request(Method::POST, "/auth/login", &[], payload.to_string())).await;
        assert_eq!(variant.status, StatusCode::TOO_MANY_REQUESTS, "{spelling:?}");
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

async fn login_mutation_counts(pool: &PgPool) -> (i64, i64, String) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events),
                (SELECT secret_hash FROM credentials WHERE kind = 'password')",
    )
    .fetch_one(pool)
    .await
    .expect("session/audit counts and unchanged hash")
}
