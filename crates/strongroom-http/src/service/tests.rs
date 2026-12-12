use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

use rama::http::{Body, Method};
use strongroom_core::auth::service_key::ServiceKeyDigest;

use crate::test_support::{Captured, Headers, PendingBody, Reply, closed_pool, send};

mod delegation;
mod postgres;
mod sdk;

const BASE: &str = include_str!("../../tests/fixtures/config.toml");
const ACCOUNTS: &str = include_str!("../../tests/fixtures/accounts.toml");
pub(super) const KEY: &str = "srk1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER_KEY: &str = "srk1__-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const REGISTRATION: &str = r#"{
    "external_id": "app-user-7", "identity_kind": "email",
    "identity": "New.User@example.test", "password": "correct horse battery"
}"#;

pub(super) fn config() -> Config {
    format!("{BASE}\n{ACCOUNTS}").parse().expect("namespace config")
}

pub(super) fn keys() -> ServiceKeys {
    ServiceKeys::from_digests([(
        "users".to_owned(),
        ServiceKeyDigest::from_key(KEY).expect("service key"),
    )])
}

fn state_with(edit: impl FnOnce(&mut Config)) -> ServiceState {
    let mut config = config();
    edit(&mut config);
    ServiceState::new(closed_pool(), &config, &keys(), Arc::default()).expect("service state")
}

fn served(
    state: ServiceState,
) -> impl rama::Service<Request, Output = Response, Error = Infallible> {
    crate::service(router(state))
}

/// A server-to-server request: no browser headers, the users key unless replaced.
fn call(method: Method, uri: &str, headers: Headers<'_>, body: impl Into<Body>) -> Request {
    let builder = Request::builder().method(method).uri(uri);
    let named = |name: &str| headers.iter().any(|(header, _)| header.eq_ignore_ascii_case(name));
    let builder =
        if named(SERVICE_KEY_HEADER) { builder } else { builder.header(SERVICE_KEY_HEADER, KEY) };
    let builder = headers.iter().fold(builder, |b, (name, value)| b.header(*name, *value));
    builder.body(body.into()).expect("service request")
}

fn error(reply: &Reply) -> serde_json::Value {
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store", "{}", reply.text());
    serde_json::from_str(reply.text()).expect("JSON error")
}

#[tokio::test]
async fn service_routes_exist_only_for_keyed_namespaces() {
    let app = served(state_with(|_| {}));
    for (method, path, status) in [
        (Method::GET, "/accounts/users/service/events", StatusCode::SERVICE_UNAVAILABLE),
        (Method::POST, "/accounts/users/service/registrations", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/verifications", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/registrations/cancel", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/recoveries", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/suspensions", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/reinstatements", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/revocations", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/imports", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/users/service/imports/password", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/admin/service/suspensions", StatusCode::NOT_FOUND),
        (Method::GET, "/accounts/admin/service/events", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/admin/service/recoveries", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/users/recovery", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/admin/service/registrations", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/users/auth/login", StatusCode::NOT_FOUND),
        (Method::GET, "/accounts/users/me", StatusCode::NOT_FOUND),
        (Method::GET, "/accounts/users/verify/x", StatusCode::NOT_FOUND),
        (Method::GET, "/accounts/users/service/registrations", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let reply = send(&app, call(method.clone(), path, &[], "{")).await;
        assert_eq!(reply.status, status, "{method} {path}: {}", reply.text());
    }
    // A key without registration serves the feed and recovery links alone.
    let feed_only = served(state_with(|config| {
        let toml = format!("{BASE}\n{ACCOUNTS}").replace("register = true", "register = false");
        *config = toml.parse().expect("feed-only namespace");
    }));
    for (method, path, status) in [
        (Method::GET, "/accounts/users/service/events", StatusCode::SERVICE_UNAVAILABLE),
        (Method::POST, "/accounts/users/service/recoveries", StatusCode::BAD_REQUEST),
        (Method::POST, "/accounts/users/service/registrations", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/users/service/registrations/cancel", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/users/service/verifications", StatusCode::NOT_FOUND),
        (Method::POST, "/accounts/users/service/revocations", StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(send(&feed_only, call(method, path, &[], "{")).await.status, status, "{path}");
    }
    // `import = true` adds imports, under their own refusal message.
    let importing = served(state_with(|config| {
        let toml = format!("{BASE}\n{ACCOUNTS}").replace("register = true", "import = true");
        *config = toml.parse().expect("importing namespace");
    }));
    for path in ["/accounts/users/service/imports", "/accounts/users/service/imports/password"] {
        let reply = send(&importing, call(Method::POST, path, &[], "{")).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(error(&reply), serde_json::json!({"error": "invalid import request"}), "{path}");
    }
    let registrations = "/accounts/users/service/registrations";
    assert_eq!(
        send(&importing, call(Method::POST, registrations, &[], "{")).await.status,
        StatusCode::NOT_FOUND,
        "importing is not registering"
    );
    let unkeyed =
        ServiceState::new(closed_pool(), &config(), &ServiceKeys::default(), Arc::default());
    assert_eq!(
        unkeyed.err().map(|error| error.to_string()).as_deref(),
        Some("no service key was read for namespace `users`")
    );
}

#[tokio::test]
async fn browsers_and_wrong_keys_are_refused_before_any_work() {
    let app = served(state_with(|_| {}));
    let path = "/accounts/users/service/registrations";
    let uniform = format!("srk1_{}", "A".repeat(43));
    let cases: [(Headers<'_>, StatusCode, &str); 10] = [
        (&[(SERVICE_KEY_HEADER, OTHER_KEY)], StatusCode::UNAUTHORIZED, "invalid service key"),
        (&[(SERVICE_KEY_HEADER, "")], StatusCode::UNAUTHORIZED, "invalid service key"),
        (&[(SERVICE_KEY_HEADER, &uniform)], StatusCode::UNAUTHORIZED, "invalid service key"),
        (&[(SERVICE_KEY_HEADER, &KEY[..47])], StatusCode::UNAUTHORIZED, "invalid service key"),
        (
            &[(SERVICE_KEY_HEADER, KEY), (SERVICE_KEY_HEADER, KEY)],
            StatusCode::UNAUTHORIZED,
            "invalid service key",
        ),
        (
            &[("authorization", KEY), (SERVICE_KEY_HEADER, "Bearer x")],
            StatusCode::UNAUTHORIZED,
            "invalid service key",
        ),
        (&[("origin", "https://app.example.test")], StatusCode::FORBIDDEN, "request not allowed"),
        (&[("sec-fetch-site", "same-origin")], StatusCode::FORBIDDEN, "request not allowed"),
        (&[("sec-fetch-mode", "cors")], StatusCode::FORBIDDEN, "request not allowed"),
        (
            &[("Sec-Fetch-Dest", "empty"), (SERVICE_KEY_HEADER, OTHER_KEY)],
            StatusCode::FORBIDDEN,
            "request not allowed",
        ),
    ];
    for (headers, status, message) in cases {
        let polls = Arc::new(AtomicUsize::new(0));
        let body = Body::new(PendingBody(Arc::clone(&polls)));
        let reply = send(&app, call(Method::POST, path, headers, body)).await;
        assert_eq!(reply.status, status, "{headers:?}");
        assert_eq!(error(&reply), serde_json::json!({ "error": message }), "{headers:?}");
        assert_eq!(polls.load(Ordering::Relaxed), 0, "refused before the body: {headers:?}");
    }
    // Without any key header at all.
    let mut bare = call(Method::GET, "/accounts/users/service/events", &[], "");
    bare.headers_mut().remove(SERVICE_KEY_HEADER);
    assert_eq!(send(&app, bare).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_registration_may_omit_its_password_or_send_null_but_not_another_type() {
    let plain: RegistrationBody<'_> = decode(REGISTRATION.as_bytes()).expect("registration");
    std::assert_matches!(plain.password.map(|p| p.0), Some(Cow::Borrowed("correct horse battery")));
    let escaped = REGISTRATION.replace("correct horse", r"correct\u0020horse");
    let escaped: RegistrationBody<'_> = decode(escaped.as_bytes()).expect("escaped password");
    std::assert_matches!(escaped.password.map(|p| p.0), Some(Cow::Owned(s)) if s == "correct horse battery");
    let app = served(state_with(|config| {
        config.registration_limits.identity_burst = u16::MAX.try_into().expect("nonzero");
    }));
    let edit = |field: &str, value: Option<serde_json::Value>| {
        let mut body: serde_json::Value = serde_json::from_str(REGISTRATION).expect("payload");
        let fields = body.as_object_mut().expect("object");
        match value {
            Some(value) => fields.insert(field.to_owned(), value),
            None => fields.remove(field),
        };
        body.to_string()
    };
    let busy = (StatusCode::SERVICE_UNAVAILABLE, serde_json::json!({"error": "server busy"}));
    let malformed = (StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid json"}));
    // Omitted or null is a registration without a password: it passes the
    // boundary and reaches the (closed) database. Another type does not.
    for (body, (status, expected)) in [
        (edit("password", None), busy.clone()),
        (edit("password", Some(serde_json::Value::Null)), busy),
        (edit("password", Some(7.into())), malformed.clone()),
        (edit("password", Some(serde_json::json!(["x"]))), malformed),
    ] {
        let reply = send(
            &app,
            call(Method::POST, "/accounts/users/service/registrations", &[], body.clone()),
        )
        .await;
        assert_eq!(reply.status, status, "{body}");
        assert_eq!(error(&reply), expected, "{body}");
    }
}

#[tokio::test]
async fn registrations_are_validated_at_the_boundary() {
    // One identity, many attempts: lift its budget out of the way.
    let app = served(state_with(|config| {
        config.registration_limits.identity_burst = u16::MAX.try_into().expect("nonzero");
    }));
    let edit = |field: &str, value: serde_json::Value| {
        let mut body: serde_json::Value = serde_json::from_str(REGISTRATION).expect("payload");
        body[field] = value;
        body.to_string()
    };
    let cases = [
        ("{".to_owned(), StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid json"})),
        (
            edit("org_id", "x".into()),
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "invalid json"}),
        ),
        (
            edit("identity_kind", "username".into()),
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "invalid registration request"}),
        ),
        (
            edit("identity", "not-an-address".into()),
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "invalid registration request"}),
        ),
        (
            edit("identity", "a\u{0}b@example.test".into()),
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "invalid registration request"}),
        ),
        (
            edit("external_id", "".into()),
            StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "invalid registration request"}),
        ),
        // The password policy comes after the receipt lookup, which answers a
        // replay first: a weak password reaches the (closed) database here.
        (
            edit("password", "short".into()),
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "server busy"}),
        ),
        (
            "x".repeat(crate::public::MAX_BODY_BYTES + 1),
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({"error": "request body too large"}),
        ),
    ];
    for (body, status, expected) in cases {
        let reply = send(
            &app,
            call(Method::POST, "/accounts/users/service/registrations", &[], body.clone()),
        )
        .await;
        assert_eq!(reply.status, status, "{body}");
        assert_eq!(error(&reply), expected, "{body}");
    }
    for (body, expected) in [
        ("{", "invalid json"),
        (r#"{"identity_kind":"email"}"#, "invalid json"),
        (r#"{"identity_kind":"email","identity":"a@example.test","user_id":"x"}"#, "invalid json"),
        (r#"{"identity_kind":"email","identity":""}"#, "invalid recovery request"),
        (
            r#"{"identity_kind":"email","identity":"a\u0000@example.test"}"#,
            "invalid recovery request",
        ),
        (r#"{"identity_kind":"username","identity":"a@example.test"}"#, "invalid recovery request"),
    ] {
        let reply =
            send(&app, call(Method::POST, "/accounts/users/service/recoveries", &[], body)).await;
        assert_eq!(
            (reply.status, error(&reply)),
            (StatusCode::BAD_REQUEST, serde_json::json!({ "error": expected })),
            "{body}"
        );
    }
    for body in
        ["{", r#"{"user_id":"x"}"#, r#"{"user_id":"00000000-0000-7000-8000-000000000003","x":1}"#]
    {
        let reply =
            send(&app, call(Method::POST, "/accounts/users/service/verifications", &[], body))
                .await;
        assert_eq!(
            (reply.status, error(&reply)),
            (StatusCode::BAD_REQUEST, serde_json::json!({"error": "invalid json"})),
            "{body}"
        );
    }
}

#[tokio::test]
async fn invalid_username_does_not_spend_the_valid_names_budget() {
    let app = served(state_with(|config| {
        let accounts =
            ACCOUNTS.replace("register = true", "register = true\nregister_kinds = [\"username\"]");
        *config = format!("{BASE}\n{accounts}").parse().expect("username namespace");
        config.registration_limits.identity_burst = 1.try_into().expect("nonzero");
    }));
    let path = "/accounts/users/service/registrations";
    let named =
        REGISTRATION.replace("\"email\"", "\"username\"").replace("New.User@example.test", "alice");
    for (body, status) in [
        (named.replace("alice", " alice "), StatusCode::BAD_REQUEST),
        (named.replace("app-user-7", ""), StatusCode::BAD_REQUEST),
        (named.replace("\"correct horse battery\"", "null"), StatusCode::BAD_REQUEST),
        (named, StatusCode::SERVICE_UNAVAILABLE),
    ] {
        assert_eq!(send(&app, call(Method::POST, path, &[], body)).await.status, status);
    }
}

#[tokio::test]
async fn registration_and_issue_budgets_refuse_with_their_own_messages() {
    let state = state_with(|config| {
        config.registration_limits.global_burst = 2.try_into().expect("nonzero");
        config.registration_limits.global_attempts = 1.try_into().expect("nonzero");
        config.registration_limits.global_period_seconds = u16::MAX.try_into().expect("nonzero");
        config.registration_limits.identity_burst = 1.try_into().expect("nonzero");
        config.verification_issue_limits.user_burst = 1.try_into().expect("nonzero");
    });
    let app = served(state);
    let path = "/accounts/users/service/registrations";
    // Reaches the (closed) database once, then this identity's budget is spent,
    // whatever its spelling.
    let first = send(&app, call(Method::POST, path, &[], REGISTRATION)).await;
    assert_eq!(first.status, StatusCode::SERVICE_UNAVAILABLE, "{}", first.text());
    let respelled = REGISTRATION.replace("New.User@example.test", " NEW.USER@EXAMPLE.TEST ");
    let second = send(&app, call(Method::POST, path, &[], respelled)).await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error(&second), serde_json::json!({"error": "registration rate limited"}));
    assert!(second.headers.contains_key(header::RETRY_AFTER));
    // The router-wide budget is spent too, before any body is read.
    let polls = Arc::new(AtomicUsize::new(0));
    let third =
        send(&app, call(Method::POST, path, &[], Body::new(PendingBody(Arc::clone(&polls))))).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(polls.load(Ordering::Relaxed), 0);

    let issue = r#"{"user_id":"00000000-0000-7000-8000-000000000003"}"#;
    let path = "/accounts/users/service/verifications";
    assert_eq!(
        send(&app, call(Method::POST, path, &[], issue)).await.status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    let limited = send(&app, call(Method::POST, path, &[], issue)).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error(&limited), serde_json::json!({"error": "verification rate limited"}));
    let other = issue.replace("0003", "0004");
    assert_eq!(
        send(&app, call(Method::POST, path, &[], other)).await.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "budgets are per user"
    );
}

#[tokio::test]
async fn recovery_cancel_and_feed_budgets_refuse_before_any_work() {
    let n = |value: u16| value.try_into().expect("nonzero");
    let app = served(state_with(|config| {
        config.recovery_issue_limits.identity_burst = n(1);
        config.recovery_issue_limits.global_burst = n(3);
        config.recovery_issue_limits.global_period_seconds = n(u16::MAX);
        config.registration_cancel_limits.global_burst = n(1);
        config.registration_cancel_limits.global_period_seconds = n(u16::MAX);
        config.event_feed_limits.global_burst = n(1);
        config.event_feed_limits.global_period_seconds = n(u16::MAX);
    }));
    let path = "/accounts/users/service/recoveries";
    let body = |identity: &str| {
        serde_json::json!({ "identity_kind": "email", "identity": identity }).to_string()
    };
    // Reaches the (closed) database once; then the address's budget is spent,
    // whatever its spelling and whether or not it has an account.
    let statuses = [
        send(&app, call(Method::POST, path, &[], body("Who@Example.test"))).await.status,
        send(&app, call(Method::POST, path, &[], body(" who@example.TEST "))).await.status,
        send(&app, call(Method::POST, path, &[], body("other@example.test"))).await.status,
    ];
    assert_eq!(
        statuses,
        [
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE
        ]
    );
    let polls = Arc::new(AtomicUsize::new(0));
    let limited =
        send(&app, call(Method::POST, path, &[], Body::new(PendingBody(Arc::clone(&polls))))).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error(&limited), serde_json::json!({"error": "recovery issue rate limited"}));
    assert_eq!(polls.load(Ordering::Relaxed), 0, "the router-wide budget comes before the body");
    for (method, path, message) in [
        (Method::POST, "/accounts/users/service/registrations/cancel", "cancellation rate limited"),
        (Method::GET, "/accounts/users/service/events", "event feed rate limited"),
    ] {
        let first = send(&app, call(method.clone(), path, &[], r#"{"external_id":"x"}"#)).await;
        assert_eq!(first.status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {}", first.text());
        let polls = Arc::new(AtomicUsize::new(0));
        let pending = Body::new(PendingBody(Arc::clone(&polls)));
        let refused = send(&app, call(method, path, &[], pending)).await;
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_eq!(error(&refused), serde_json::json!({ "error": message }));
        assert!(refused.headers.contains_key(header::RETRY_AFTER));
        assert_eq!(polls.load(Ordering::Relaxed), 0, "{path}: refused before the body");
    }
}

#[tokio::test]
async fn account_control_and_imports_each_share_one_budget_spent_before_the_body() {
    let n = |value: u16| value.try_into().expect("nonzero");
    let app = served(state_with(|config| {
        let toml = format!("{BASE}\n{ACCOUNTS}").replace("register = true", "import = true");
        *config = toml.parse().expect("importing namespace");
        config.account_control_limits.global_burst = n(1);
        config.account_control_limits.global_period_seconds = n(u16::MAX);
        config.import_limits.global_burst = n(1);
        config.import_limits.global_period_seconds = n(u16::MAX);
    }));
    let user = serde_json::json!({ "user_id": Uuid::max() }).to_string();
    for (family, message) in [
        (
            ["suspensions", "reinstatements", "revocations"].as_slice(),
            "account control rate limited",
        ),
        (["imports", "imports/password"].as_slice(), "import rate limited"),
    ] {
        let first = format!("/accounts/users/service/{}", family[0]);
        let reply = send(&app, call(Method::POST, &first, &[], user.clone())).await;
        assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{first}: {}", reply.text());
        for route in family {
            let path = format!("/accounts/users/service/{route}");
            let polls = Arc::new(AtomicUsize::new(0));
            let pending = Body::new(PendingBody(Arc::clone(&polls)));
            let refused = send(&app, call(Method::POST, &path, &[], pending)).await;
            assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS, "{path}");
            assert_eq!(error(&refused), serde_json::json!({ "error": message }), "{path}");
            assert!(refused.headers.contains_key(header::RETRY_AFTER), "{path}");
            assert_eq!(polls.load(Ordering::Relaxed), 0, "{path}: refused before the body");
        }
    }
}

#[test]
fn feed_queries_are_strict() {
    let cursor = "AQAAAAAAAAAB_____________________w";
    assert!(cursor.parse::<EventCursor>().is_ok());
    let ok = |query: Option<&str>| {
        feed_query(query).map(|(after, limit)| (after.is_some(), limit.get()))
    };
    for (query, expected) in [
        (None, (false, 100)),
        (Some(""), (false, 100)),
        (Some("limit=1"), (false, 1)),
        (Some("limit=500"), (false, 500)),
        (Some(&*format!("after={cursor}")), (true, 100)),
        (Some(&*format!("after={cursor}&limit=7")), (true, 7)),
        (Some(&*format!("limit=7&after={cursor}&")), (true, 7)),
    ] {
        assert_eq!(ok(query).expect("valid query"), expected, "{query:?}");
    }
    for query in [
        "limit=0",
        "limit=501",
        "limit=01",
        "limit=-1",
        "limit=1.5",
        "limit=",
        "limit",
        "limit=1&limit=2",
        "after=nope",
        "after=",
        "cursor=x",
        &format!("after={cursor}&after={cursor}"),
        &format!("after={}", cursor.replace('_', "%5F")),
    ] {
        assert!(feed_query(Some(query)).is_err(), "{query:?}");
    }
}

#[tokio::test]
async fn service_decisions_are_counted_and_logged_without_secrets() {
    let (log, _capture) = Captured::install();
    let metrics = Arc::new(Metrics::default());
    let state =
        ServiceState::new(closed_pool(), &config(), &keys(), Arc::clone(&metrics)).expect("state");
    let app = served(state);
    let path = "/accounts/users/service/registrations";
    let weak = REGISTRATION.replace("\"email\"", "\"username\"");
    let statuses = [
        send(&app, call(Method::POST, path, &[(SERVICE_KEY_HEADER, OTHER_KEY)], REGISTRATION))
            .await
            .status,
        send(&app, call(Method::POST, path, &[], weak)).await.status,
        send(&app, call(Method::POST, path, &[], REGISTRATION)).await.status,
        send(
            &app,
            call(
                Method::POST,
                "/accounts/users/service/recoveries",
                &[],
                r#"{"identity_kind":"email","identity":"New.User@example.test"}"#,
            ),
        )
        .await
        .status,
    ];
    assert_eq!(
        statuses,
        [
            StatusCode::UNAUTHORIZED,
            StatusCode::BAD_REQUEST,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::SERVICE_UNAVAILABLE
        ]
    );
    let counters = metrics.render();
    for outcome in ["unauthorized", "refused", "busy"] {
        let line = format!("strongroom_registration_total{{outcome=\"{outcome}\"}} 1");
        assert!(counters.contains(&line), "{line} in {counters}");
    }
    let text = log.text();
    let lines: Vec<_> = text.lines().filter(|line| line.contains("service decision")).collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[1].contains("reason=invalid registration request"), "{}", lines[1]);
    assert!(lines[3].contains(r#"action="recovery" outcome="error""#), "{}", lines[3]);
    assert!(
        counters.contains("strongroom_recovery_issue_total{outcome=\"error\"} 1"),
        "{counters}"
    );
    for secret in [KEY, &KEY[5..], OTHER_KEY, "correct horse", "new.user", "New.User"] {
        assert!(!text.contains(secret), "{secret} leaked into {text}");
    }
}

#[tokio::test]
async fn account_control_and_import_decisions_are_counted_and_logged() {
    let (log, _capture) = Captured::install();
    let metrics = Arc::new(Metrics::default());
    let config: Config = format!("{BASE}\n{ACCOUNTS}")
        .replace("register = true", "register = true\nimport = true")
        .parse()
        .expect("importing namespace");
    let state =
        ServiceState::new(closed_pool(), &config, &keys(), Arc::clone(&metrics)).expect("state");
    let app = served(state);
    let user = serde_json::json!({ "user_id": Uuid::max() }).to_string();
    let hash = "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6";
    let replacement = serde_json::json!({
        "source": "legacy", "external_id": "user-42",
        "expected_password_hash": hash, "password_hash": hash,
    })
    .to_string();
    let statuses = [
        send(&app, call(Method::POST, "/accounts/users/service/suspensions", &[], user.clone()))
            .await
            .status,
        send(&app, call(Method::POST, "/accounts/users/service/revocations", &[], "{}"))
            .await
            .status,
        send(
            &app,
            call(Method::POST, "/accounts/users/service/imports/password", &[], replacement),
        )
        .await
        .status,
        send(&app, call(Method::POST, "/accounts/users/service/imports", &[], "[]")).await.status,
    ];
    assert_eq!(
        statuses,
        [
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::BAD_REQUEST,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::BAD_REQUEST
        ]
    );
    let counters = metrics.render();
    for line in [
        "strongroom_account_control_total{outcome=\"busy\"} 1",
        "strongroom_account_control_total{outcome=\"refused\"} 1",
        "strongroom_import_total{outcome=\"busy\"} 1",
        "strongroom_import_total{outcome=\"refused\"} 1",
    ] {
        assert!(counters.contains(line), "{line} in {counters}");
    }
    let text = log.text();
    for action in ["suspension", "revocation", "password_replacement", "import"] {
        assert!(text.contains(&format!("action=\"{action}\"")), "{action} in {text}");
    }
    assert!(!text.contains(hash) && !text.contains(&hash[7..]), "a hash reached the log: {text}");
}

#[tokio::test]
async fn cancellations_are_validated_at_the_boundary() {
    let app = served(state_with(|_| {}));
    let path = "/accounts/users/service/registrations/cancel";
    for (body, expected) in [
        ("{", serde_json::json!({"error": "invalid json"})),
        (r#"{"external_id": 7}"#, serde_json::json!({"error": "invalid json"})),
        (r#"{"external_id": "a", "user_id": "x"}"#, serde_json::json!({"error": "invalid json"})),
        (r#"{"external_id": ""}"#, serde_json::json!({"error": "invalid registration request"})),
        (r#"{"external_id": " a"}"#, serde_json::json!({"error": "invalid registration request"})),
    ] {
        let reply = send(&app, call(Method::POST, path, &[], body)).await;
        assert_eq!((reply.status, error(&reply)), (StatusCode::BAD_REQUEST, expected), "{body}");
    }
    let wrong =
        send(&app, call(Method::POST, path, &[(SERVICE_KEY_HEADER, OTHER_KEY)], "{}")).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let reached =
        send(&app, call(Method::POST, path, &[], r#"{"external_id": "app-user-7"}"#)).await;
    assert_eq!(reached.status, StatusCode::SERVICE_UNAVAILABLE, "{}", reached.text());
}

#[tokio::test]
async fn each_namespace_spends_only_its_own_budgets() {
    let toml = format!("{BASE}\n{ACCOUNTS}").replace(
        "[accounts.admin]\n",
        "[accounts.admin]\nregister = true\nservice_key_env = \"STRONGROOM_ADMIN_SERVICE_KEY\"\n",
    );
    let mut config: Config = toml.parse().expect("two registering namespaces");
    config.registration_limits.global_burst = 1.try_into().expect("nonzero");
    config.registration_limits.global_period_seconds = u16::MAX.try_into().expect("nonzero");
    config.verification_issue_limits.global_burst = 1.try_into().expect("nonzero");
    config.verification_issue_limits.global_period_seconds = u16::MAX.try_into().expect("nonzero");
    let keys = ServiceKeys::from_digests([
        ("users".to_owned(), ServiceKeyDigest::from_key(KEY).expect("users key")),
        ("admin".to_owned(), ServiceKeyDigest::from_key(OTHER_KEY).expect("admin key")),
    ]);
    let app =
        served(ServiceState::new(closed_pool(), &config, &keys, Arc::default()).expect("state"));
    for (action, body) in [
        ("registrations", REGISTRATION),
        ("verifications", r#"{"user_id":"00000000-0000-7000-8000-000000000003"}"#),
    ] {
        let users = format!("/accounts/users/service/{action}");
        let admin = format!("/accounts/admin/service/{action}");
        let admin_key = [(SERVICE_KEY_HEADER, OTHER_KEY)];
        let statuses = [
            send(&app, call(Method::POST, &users, &[], body)).await.status,
            send(&app, call(Method::POST, &users, &[], body)).await.status,
            send(&app, call(Method::POST, &admin, &admin_key, body)).await.status,
        ];
        assert_eq!(
            statuses,
            [
                StatusCode::SERVICE_UNAVAILABLE,
                StatusCode::TOO_MANY_REQUESTS,
                StatusCode::SERVICE_UNAVAILABLE
            ],
            "{action}: one namespace's exhausted budget never refuses another's"
        );
    }
}
