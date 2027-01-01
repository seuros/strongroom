//! The delegation routes of the service API: which exist, what refuses before
//! any work, how answers map to statuses, and (against PostgreSQL) a whole
//! connection through the RPC and the personal-token routes.

use super::*;
use serde_json::json;

use super::postgres::{Apps, apps, bearer, body, drop_schema, login, prepared};

pub(super) const RESOURCE: &str = "https://rog.usaid.com/mcp";
const DELEGATION: &str = "\n[accounts.users.delegation]\nresources = [\"https://rog.usaid.com/mcp\", \
                          \"https://rog.usaid.com/files\"]\n";
const PREFIX: &str = "/accounts/users/service/delegation";
pub(super) const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
/// RFC 7636 Appendix B.
pub(super) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub(super) const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

pub(super) fn delegating(extra: &str) -> Config {
    format!("{BASE}\n{ACCOUNTS}{DELEGATION}{extra}").parse().expect("delegating namespace")
}

/// [`delegating`] with TOTP on, its key read from `key_file`.
pub(super) fn delegating_with_mfa(key_file: &std::path::Path) -> Config {
    format!("mfa_key_file = {key_file:?}\n{BASE}\n{ACCOUNTS}{DELEGATION}")
        .parse()
        .expect("delegating namespace with MFA")
}

fn delegating_state(config: &Config) -> ServiceState {
    ServiceState::new(closed_pool(), config, &keys(), Arc::default()).expect("service state")
}

fn path(suffix: &str) -> String {
    format!("{PREFIX}{suffix}")
}

fn post(suffix: &str, body: &serde_json::Value) -> Request {
    call(Method::POST, &path(suffix), &[], body.to_string())
}

fn get(suffix: &str) -> Request {
    call(Method::GET, &path(suffix), &[], "")
}

#[tokio::test]
async fn delegation_routes_exist_only_where_delegation_is_configured() {
    let without = served(state_with(|_| {}));
    let with = served(delegating_state(&delegating("")));
    let client = format!("/clients/{}", Uuid::nil());
    for (method, suffix) in [
        (Method::POST, "/clients"),
        (Method::GET, client.as_str()),
        (Method::POST, "/authorizations/check"),
        (Method::POST, "/codes"),
        (Method::POST, "/exchanges"),
        (Method::POST, "/refreshes"),
        (Method::POST, "/introspections"),
        (Method::GET, "/grants?user_id=00000000-0000-7000-8000-000000000003"),
        (Method::POST, "/revocations"),
        (Method::POST, "/grants/revocations"),
        (Method::POST, "/token-revocations"),
        (Method::POST, "/personal-tokens"),
        (Method::GET, "/personal-tokens?user_id=00000000-0000-7000-8000-000000000003"),
        (Method::POST, "/personal-tokens/renewals"),
        (Method::POST, "/personal-tokens/rotations"),
        (Method::POST, "/personal-tokens/revocations"),
    ] {
        let uri = path(suffix);
        let missing = send(&without, call(method.clone(), &uri, &[], "{")).await;
        assert_eq!(missing.status, StatusCode::NOT_FOUND, "{method} {uri}");
        let served = send(&with, call(method.clone(), &uri, &[], "{")).await;
        assert_ne!(served.status, StatusCode::NOT_FOUND, "{method} {uri}: {}", served.text());
        assert_ne!(served.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
    }
    // The admin namespace has no service key, so no delegation either.
    let admin = "/accounts/admin/service/delegation/clients";
    assert_eq!(
        send(&with, call(Method::POST, admin, &[], "{")).await.status,
        StatusCode::NOT_FOUND
    );
    // The existing session revocation route keeps its own meaning.
    let revocations = "/accounts/users/service/revocations";
    let reply = send(&with, call(Method::POST, revocations, &[], "{")).await;
    assert_eq!(error(&reply), json!({"error": "invalid json"}));
}

#[tokio::test]
async fn browsers_and_wrong_keys_never_reach_a_delegation_route() {
    let app = served(delegating_state(&delegating("")));
    for suffix in ["/clients", "/exchanges", "/introspections", "/personal-tokens"] {
        let cases: [(Headers<'_>, StatusCode, &str); 4] = [
            (&[(SERVICE_KEY_HEADER, OTHER_KEY)], StatusCode::UNAUTHORIZED, "invalid service key"),
            (
                &[(SERVICE_KEY_HEADER, KEY), (SERVICE_KEY_HEADER, KEY)],
                StatusCode::UNAUTHORIZED,
                "invalid service key",
            ),
            (&[("origin", "https://claude.ai")], StatusCode::FORBIDDEN, "request not allowed"),
            (&[("sec-fetch-mode", "cors")], StatusCode::FORBIDDEN, "request not allowed"),
        ];
        for (headers, status, message) in cases {
            let polls = Arc::new(AtomicUsize::new(0));
            let body = Body::new(PendingBody(Arc::clone(&polls)));
            let reply = send(&app, call(Method::POST, &path(suffix), headers, body)).await;
            assert_eq!(reply.status, status, "{suffix} {headers:?}");
            assert_eq!(error(&reply), json!({ "error": message }), "{suffix} {headers:?}");
            assert_eq!(polls.load(Ordering::Relaxed), 0, "refused before the body");
        }
    }
}

#[tokio::test]
async fn malformed_requests_are_refused_without_echoing_any_secret() {
    let app = served(delegating_state(&delegating("")));
    let secret = format!("srd1_{}", "A".repeat(43));
    let session = format!("sr1_{}", "B".repeat(43));
    for (request, status, expected) in [
        (
            post("/clients", &json!({"name": "x"})),
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_request"}),
        ),
        (
            post(
                "/exchanges",
                &json!({"client_id": "not-a-uuid", "code": secret, "code_verifier": VERIFIER}),
            ),
            StatusCode::UNAUTHORIZED,
            json!({"error": "invalid_client"}),
        ),
        (
            post("/exchanges", &json!({"client_id": Uuid::nil(), "code": secret, "surprise": 1})),
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_request"}),
        ),
        (
            post("/refreshes", &json!({"client_id": "nope", "refresh_token": secret})),
            StatusCode::UNAUTHORIZED,
            json!({"error": "invalid_client"}),
        ),
        (
            post(
                "/codes",
                &json!({
                    "session_token": secret, "client_id": Uuid::nil(), "redirect_uri": REDIRECT,
                    "resource": RESOURCE, "code_challenge": CHALLENGE, "approved_scope": "read",
                }),
            ),
            StatusCode::UNAUTHORIZED,
            json!({"error": "invalid_session"}),
        ),
        (
            post(
                "/personal-tokens/revocations",
                &json!({"session_token": format!("{session}x"), "token_id": Uuid::nil()}),
            ),
            StatusCode::UNAUTHORIZED,
            json!({"error": "invalid_session"}),
        ),
        (
            post(
                "/revocations",
                &json!({"operation_id": "x", "user_id": Uuid::nil(), "client_id": Uuid::nil()}),
            ),
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_request"}),
        ),
        (get("/grants"), StatusCode::BAD_REQUEST, json!({"error": "invalid query"})),
        (get("/grants?user_id=x"), StatusCode::BAD_REQUEST, json!({"error": "invalid query"})),
        (get("/clients/not-a-uuid"), StatusCode::NOT_FOUND, json!({"error": "not_found"})),
    ] {
        let uri = request.uri().to_string();
        let reply = send(&app, request).await;
        assert_eq!((reply.status, error(&reply)), (status, expected), "{uri}");
        assert!(!reply.text().contains(&secret) && !reply.text().contains(&session), "{uri}");
    }
}

#[tokio::test]
async fn introspection_for_an_unlisted_resource_is_inactive_without_the_database() {
    let app = served(delegating_state(&delegating("")));
    let token = format!("srd1_{}", "A".repeat(43));
    let reply = send(
        &app,
        post(
            "/introspections",
            &json!({"access_token": token, "resource": "https://elsewhere.test/mcp"}),
        ),
    )
    .await;
    assert_eq!((reply.status, error(&reply)), (StatusCode::OK, json!({"active": false})));
    // A listed resource needs the store, which is down here: 503, never active.
    let reply =
        send(&app, post("/introspections", &json!({"access_token": token, "resource": RESOURCE})))
            .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{}", reply.text());
    assert!(!reply.text().contains("active"));
}

#[tokio::test]
async fn every_resource_field_takes_a_string_or_an_array_and_needs_exactly_one() {
    let app = served(delegating_state(&delegating("")));
    let session = format!("sr1_{}", "A".repeat(43));
    let token = format!("srd1_{}", "A".repeat(43));
    let unlisted = "https://elsewhere.test/mcp";
    // The form never matters: a string and an array of one are the same.
    for resource in [json!(unlisted), json!([unlisted])] {
        let reply = send(
            &app,
            post("/introspections", &json!({"access_token": token, "resource": resource})),
        )
        .await;
        assert_eq!((reply.status, error(&reply)), (StatusCode::OK, json!({"active": false})));
    }
    // Several are invalid_target, none (absent, null or empty) invalid_request,
    // before any work, on every route that needs exactly one.
    let several = json!([RESOURCE, "https://rog.usaid.com/files"]);
    let bodies = |resource: Option<serde_json::Value>| {
        let mut bodies = [
            ("/introspections", json!({"access_token": token})),
            (
                "/codes",
                json!({"session_token": session, "client_id": Uuid::nil(), "redirect_uri": REDIRECT,
                       "code_challenge": CHALLENGE, "approved_scope": "read"}),
            ),
            ("/personal-tokens", json!({"session_token": session, "name": "CLI", "scope": "read"})),
        ];
        if let Some(resource) = resource {
            for (_, body) in &mut bodies {
                body["resource"] = resource.clone();
            }
        }
        bodies
    };
    for (resource, expected) in [
        (Some(several), json!({"error": "invalid_target"})),
        (None, json!({"error": "invalid_request"})),
        (Some(json!(null)), json!({"error": "invalid_request"})),
        (Some(json!([])), json!({"error": "invalid_request"})),
    ] {
        for (suffix, body) in bodies(resource.clone()) {
            let reply = send(&app, post(suffix, &body)).await;
            assert_eq!(
                (reply.status, error(&reply)),
                (StatusCode::BAD_REQUEST, expected.clone()),
                "{suffix} {resource:?}"
            );
        }
    }
    let check = |resource: serde_json::Value| {
        post(
            "/authorizations/check",
            &json!({"client_id": Uuid::nil(), "response_type": "code", "redirect_uri": REDIRECT,
                    "resource": resource, "code_challenge": CHALLENGE,
                    "code_challenge_method": "S256"}),
        )
    };
    // The check counts resources only after the client and its redirect URI
    // hold, which needs the (here closed) store: never a refusal before that.
    for resources in [json!([RESOURCE, RESOURCE]), json!([])] {
        let reply = send(&app, check(resources)).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{}", reply.text());
        assert!(!reply.text().contains("redirect_uri"));
    }
    // A malformed client ID is an unknown client, before any work.
    let reply = send(
        &app,
        post(
            "/authorizations/check",
            &json!({"client_id": "nope", "response_type": "code", "redirect_uri": REDIRECT,
                    "resource": [RESOURCE, RESOURCE], "code_challenge": CHALLENGE,
                    "code_challenge_method": "S256"}),
        ),
    )
    .await;
    assert_eq!(error(&reply), json!({"error": "invalid_request", "reason": "unknown_client"}));
}

#[tokio::test]
async fn list_queries_are_strict_and_tampered_cursors_refused_before_any_work() {
    let app = served(delegating_state(&delegating("")));
    let user = "user_id=00000000-0000-7000-8000-000000000003";
    // A cursor this build would issue, then the same with one byte changed.
    let cursor = "AQAGYvZ2kxdOAZMAAAAAcACAAAAAAAAAQg";
    let tampered = cursor.replacen('A', "B", 1);
    for list in ["/grants", "/personal-tokens"] {
        for query in [
            String::new(),
            "user_id=x".to_owned(),
            format!("{user}&{user}"),
            format!("{user}&limit=0"),
            format!("{user}&limit=201"),
            format!("{user}&limit=05"),
            format!("{user}&limit=1&limit=2"),
            format!("{user}&cursor={tampered}"),
            format!("{user}&cursor={cursor}x"),
            format!("{user}&cursor=%41{}", &cursor[1..]),
            format!("{user}&page=2"),
            format!("{user}&cursor"),
        ] {
            let reply = send(&app, get(&format!("{list}?{query}"))).await;
            assert_eq!(
                (reply.status, error(&reply)),
                (StatusCode::BAD_REQUEST, json!({"error": "invalid query"})),
                "{list}?{query}"
            );
        }
        // A well-formed query reaches the (closed) store.
        let reply = send(&app, get(&format!("{list}?{user}&limit=200&cursor={cursor}"))).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{list}");
    }
}

#[tokio::test]
async fn client_registration_has_its_own_budget() {
    let tight = "\n[delegation_client_limits]\nglobal_attempts = 1\nglobal_period_seconds = 60\n\
                 global_burst = 1\n";
    let config = format!("{BASE}\n{tight}\n{ACCOUNTS}{DELEGATION}").parse().expect("config");
    let app = served(delegating_state(&config));
    let register = || post("/clients", &json!({"name": "Spam", "redirect_uris": [REDIRECT]}));
    // The first spends the budget (and fails on the closed store), the second is refused.
    assert_eq!(send(&app, register()).await.status, StatusCode::SERVICE_UNAVAILABLE);
    let refused = send(&app, register()).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error(&refused), json!({"error": "client registration rate limited"}));
    assert!(refused.headers.contains_key(header::RETRY_AFTER));
    // Other delegation routes keep their own budget.
    let other =
        send(&app, post("/introspections", &json!({"access_token": "x", "resource": "y"}))).await;
    assert_eq!(other.status, StatusCode::OK);
}

/// A `UUIDv7` for now, as the adapter mints one per member click.
fn operation_now() -> Uuid {
    let ms = u128::try_from(Timestamp::now().as_millisecond()).expect("after 1970");
    Uuid::from_u128((ms << 80) | (0x7 << 76) | (0b10 << 62) | 0x2a)
}

/// A member's session token from the public login of the seeded principal.
pub(super) async fn session_token(
    public: &impl rama::Service<Request, Output = Response, Error = Infallible>,
) -> String {
    let reply = send(public, login("same@example.test", "seeded-password")).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    bearer(&reply).trim_start_matches("Bearer ").to_owned()
}

async fn answered(
    service: &impl rama::Service<Request, Output = Response, Error = Infallible>,
    request: Request,
    status: StatusCode,
) -> serde_json::Value {
    let reply = send(service, request).await;
    assert_eq!(reply.status, status, "{}", reply.text());
    body(&reply)
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_a_whole_connection_through_the_rpc() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let session = session_token(&public).await;

    // Registration ignores any origin: the client is always dynamic.
    let registered = answered(
        &service,
        post(
            "/clients",
            &json!({"name": "Claude", "redirect_uris": [REDIRECT], "origin": "preregistered",
                    "token_endpoint_auth_method": "none"}),
        ),
        StatusCode::CREATED,
    )
    .await;
    let client_id = registered["client_id"].as_str().expect("client id").to_owned();
    assert_eq!(
        registered,
        json!({"client_id": client_id, "name": "Claude", "redirect_uris": [REDIRECT]})
    );
    let code_request = json!({
        "session_token": session, "client_id": client_id, "redirect_uri": REDIRECT,
        "resource": [RESOURCE], "code_challenge": CHALLENGE, "approved_scope": "read write",
    });
    let issued = answered(&service, post("/codes", &code_request), StatusCode::CREATED).await;
    let code = issued["code"].as_str().expect("code").to_owned();
    assert!(code.starts_with("sra1_"));

    // A wrong verifier is invalid_grant and echoes nothing.
    let wrong = send(
        &service,
        post(
            "/exchanges",
            &json!({"client_id": client_id, "code": code, "code_verifier": "x".repeat(43)}),
        ),
    )
    .await;
    assert_eq!(
        (wrong.status, body(&wrong)),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_grant"}))
    );
    assert!(!wrong.text().contains(&code));
    let exchange = json!({"client_id": client_id, "code": code, "code_verifier": VERIFIER,
                          "redirect_uri": REDIRECT, "resource": RESOURCE});
    let grant = answered(&service, post("/exchanges", &exchange), StatusCode::OK).await;
    let access = grant["access_token"].as_str().expect("access").to_owned();
    let refresh = grant["refresh_token"].as_str().expect("refresh").to_owned();
    assert!(access.starts_with("srd1_") && refresh.starts_with("srf1_"));
    assert_eq!(
        (grant["resource"].as_str(), grant["scope"].as_str()),
        (Some(RESOURCE), Some("read write"))
    );

    let introspected = answered(
        &service,
        post("/introspections", &json!({"access_token": access, "resource": RESOURCE})),
        StatusCode::OK,
    )
    .await;
    assert_eq!(introspected["active"], true);
    assert_eq!(introspected["kind"], "grant");
    assert_eq!(introspected["client_id"], client_id.as_str());
    assert_eq!(introspected["user_id"], "00000000-0000-7000-8000-000000000003");
    let other = answered(
        &service,
        post(
            "/introspections",
            &json!({"access_token": access, "resource": "https://rog.usaid.com/files"}),
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(other, json!({"active": false}));

    let refreshed = answered(
        &service,
        post(
            "/refreshes",
            &json!({"client_id": client_id, "refresh_token": refresh, "scope": "read"}),
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(refreshed["scope"], "read");
    let next = refreshed["refresh_token"].as_str().expect("next").to_owned();
    // Inside the minimum interval: 429 with Retry-After, nothing changes.
    let soon =
        send(&service, post("/refreshes", &json!({"client_id": client_id, "refresh_token": next})))
            .await;
    assert_eq!(soon.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body(&soon), json!({"error": "refresh_too_soon"}));
    assert!(soon.headers.contains_key(header::RETRY_AFTER));
    let widened = send(
        &service,
        post("/refreshes", &json!({"client_id": client_id, "refresh_token": next, "resource": "https://rog.usaid.com/files"})),
    )
    .await;
    assert_eq!(body(&widened), json!({"error": "invalid_target"}));

    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_a_members_grants_page_by_keyset_cursor() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    // Five consents to one client: five grants of one member.
    let (client_id, _) = connected(&public, &service).await;
    let session = session_token(&public).await;
    for _ in 0..4 {
        let code_request = json!({
            "session_token": session, "client_id": client_id, "redirect_uri": REDIRECT,
            "resource": RESOURCE, "code_challenge": CHALLENGE, "approved_scope": "read",
        });
        let issued = answered(&service, post("/codes", &code_request), StatusCode::CREATED).await;
        let exchange =
            json!({"client_id": client_id, "code": issued["code"], "code_verifier": VERIFIER});
        answered(&service, post("/exchanges", &exchange), StatusCode::OK).await;
    }
    let user = "user_id=00000000-0000-7000-8000-000000000003";
    let everything = answered(&service, get(&format!("/grants?{user}")), StatusCode::OK).await;
    let all: Vec<serde_json::Value> = everything["grants"]
        .as_array()
        .expect("grants")
        .iter()
        .map(|g| g["grant_id"].clone())
        .collect();
    assert_eq!((all.len(), &everything["next_cursor"]), (5, &serde_json::Value::Null));
    let (mut seen, mut cursor, mut pages) = (Vec::new(), None::<String>, Vec::new());
    loop {
        let query = cursor.as_ref().map_or_else(
            || format!("/grants?{user}&limit=2"),
            |cursor| format!("/grants?{user}&limit=2&cursor={cursor}"),
        );
        let page = answered(&service, get(&query), StatusCode::OK).await;
        let grants = page["grants"].as_array().expect("grants");
        pages.push(grants.len());
        seen.extend(grants.iter().map(|grant| grant["grant_id"].clone()));
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(pages, [2, 2, 1]);
    assert_eq!(seen, all, "every grant once, oldest first");
    // A cursor this build issued, tampered with: refused, not a different page.
    let issued = answered(&service, get(&format!("/grants?{user}&limit=2")), StatusCode::OK).await;
    let issued = issued["next_cursor"].as_str().expect("cursor").to_owned();
    let flipped = format!("{}{}", if issued.starts_with('A') { "B" } else { "A" }, &issued[1..]);
    let refused = send(&service, get(&format!("/grants?{user}&cursor={flipped}"))).await;
    assert_eq!(
        (refused.status, body(&refused)),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid query"}))
    );
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_personal_tokens_through_the_rpc() {
    let mut config = delegating("max_personal_tokens = 2\n");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let session = session_token(&public).await;
    // The array form of `resource`, as an adapter that collects parameters sends it.
    let create = json!({"session_token": session, "name": "Claude Code", "resource": [RESOURCE],
                        "scope": "read"});
    let created = answered(&service, post("/personal-tokens", &create), StatusCode::CREATED).await;
    let token = created["token"].as_str().expect("token").to_owned();
    let token_id = created["token_id"].as_str().expect("id").to_owned();
    assert!(token.starts_with("srp1_"));
    let introspected = answered(
        &service,
        post("/introspections", &json!({"access_token": token, "resource": RESOURCE})),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        (introspected["kind"].as_str(), introspected["token_id"].as_str()),
        (Some("personal"), Some(token_id.as_str()))
    );

    let listed = answered(
        &service,
        get("/personal-tokens?user_id=00000000-0000-7000-8000-000000000003"),
        StatusCode::OK,
    )
    .await;
    assert_eq!(listed["personal_tokens"].as_array().map(Vec::len), Some(1));
    assert_eq!(listed["next_cursor"], serde_json::Value::Null);
    assert!(listed["personal_tokens"][0].get("token").is_none(), "a list never carries a secret");

    let action = json!({"session_token": session, "token_id": token_id});
    let renewed =
        answered(&service, post("/personal-tokens/renewals", &action), StatusCode::OK).await;
    assert!(renewed["expires_at"].is_string());
    let rotated =
        answered(&service, post("/personal-tokens/rotations", &action), StatusCode::OK).await;
    let new_id = rotated["token_id"].as_str().expect("new id").to_owned();
    assert_ne!(new_id, token_id, "rotation issues a new id");
    let old = answered(
        &service,
        post("/introspections", &json!({"access_token": token, "resource": RESOURCE})),
        StatusCode::OK,
    )
    .await;
    assert_eq!(old, json!({"active": false}));
    let missing = send(&service, post("/personal-tokens/renewals", &action)).await;
    assert_eq!(
        (missing.status, body(&missing)),
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );

    // The cap: one active token now, so one more, then a conflict.
    answered(&service, post("/personal-tokens", &create), StatusCode::CREATED).await;
    let capped = send(&service, post("/personal-tokens", &create)).await;
    assert_eq!(
        (capped.status, body(&capped)),
        (StatusCode::CONFLICT, json!({"error": "personal_token_limit"}))
    );
    let unlisted = send(
        &service,
        post(
            "/personal-tokens",
            &json!({"session_token": session, "name": "x", "resource": "https://elsewhere.test"}),
        ),
    )
    .await;
    assert_eq!(body(&unlisted), json!({"error": "invalid_target"}));

    // Revocation is idempotent and answers 204 with no body.
    let revoke = json!({"session_token": session, "token_id": new_id});
    for _ in 0..2 {
        let reply = send(&service, post("/personal-tokens/revocations", &revoke)).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
        assert!(reply.body.is_empty());
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store");
    }
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_native_app_redirects_register_match_and_carry_a_code() {
    const NATIVE: &str = "com.example.app:/callback";
    const LOCALHOST: &str = "http://localhost/callback";
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    // An authority after a private-use scheme is refused at registration.
    let refused = send(
        &service,
        post("/clients", &json!({"name": "App", "redirect_uris": ["com.example.app://callback"]})),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    let registered = answered(
        &service,
        post("/clients", &json!({"name": "App", "redirect_uris": [NATIVE, LOCALHOST]})),
        StatusCode::CREATED,
    )
    .await;
    assert_eq!(registered["redirect_uris"], json!([NATIVE, LOCALHOST]));
    let client_id = registered["client_id"].as_str().expect("client id").to_owned();
    let check = |redirect_uri: &str| {
        post(
            "/authorizations/check",
            &json!({
                "client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri,
                "resource": RESOURCE, "code_challenge": CHALLENGE,
                "code_challenge_method": "S256", "scope": "read",
            }),
        )
    };
    // The private-use URI exactly; the port-less `localhost` on any port,
    // answered as the concrete URI.
    for concrete in [NATIVE, "http://localhost:53682/callback", LOCALHOST] {
        let approved = answered(&service, check(concrete), StatusCode::OK).await;
        assert_eq!(approved["redirect_uri"], concrete);
    }
    for unmatched in [
        "com.example.app:/callback/",
        "com.example.app://callback",
        "http://127.0.0.1:53682/callback",
        "http://localhost:53682/other",
    ] {
        let refused = send(&service, check(unmatched)).await;
        assert_eq!(
            body(&refused),
            json!({"error": "invalid_request", "reason": "redirect_mismatch"}),
            "{unmatched}"
        );
    }
    // A code for the concrete loopback URI, exchanged under that same URI.
    let session = session_token(&public).await;
    let concrete = "http://localhost:53682/callback";
    let issued = answered(
        &service,
        post(
            "/codes",
            &json!({
                "session_token": session, "client_id": client_id, "redirect_uri": concrete,
                "resource": RESOURCE, "code_challenge": CHALLENGE, "approved_scope": "read",
            }),
        ),
        StatusCode::CREATED,
    )
    .await;
    let exchange = json!({"client_id": client_id, "code": issued["code"],
                          "code_verifier": VERIFIER, "redirect_uri": concrete});
    let grant = answered(&service, post("/exchanges", &exchange), StatusCode::OK).await;
    assert_eq!(grant["scope"], "read");

    drop_schema(pool, &config).await;
}

/// A registered client and a fresh grant of the seeded member to it.
async fn connected(
    public: &impl rama::Service<Request, Output = Response, Error = Infallible>,
    service: &impl rama::Service<Request, Output = Response, Error = Infallible>,
) -> (String, serde_json::Value) {
    let session = session_token(public).await;
    let registered = answered(
        service,
        post("/clients", &json!({"name": "Claude", "redirect_uris": [REDIRECT]})),
        StatusCode::CREATED,
    )
    .await;
    let client_id = registered["client_id"].as_str().expect("client id").to_owned();
    let code_request = json!({
        "session_token": session, "client_id": client_id, "redirect_uri": REDIRECT,
        "resource": RESOURCE, "code_challenge": CHALLENGE, "approved_scope": "read",
    });
    let issued = answered(service, post("/codes", &code_request), StatusCode::CREATED).await;
    let exchange =
        json!({"client_id": client_id, "code": issued["code"], "code_verifier": VERIFIER});
    let grant = answered(service, post("/exchanges", &exchange), StatusCode::OK).await;
    (client_id, grant)
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_a_member_ends_one_grant_and_keeps_the_others() {
    let config = &mut delegating("");
    let pool = prepared(config).await;
    let Apps { public, service } = apps(&pool, config);
    let member = "00000000-0000-7000-8000-000000000003";
    let (_, first) = connected(&public, &service).await;
    let (_, second) = connected(&public, &service).await;
    let active = |grant: &serde_json::Value| {
        post(
            "/introspections",
            &json!({"access_token": grant["access_token"], "resource": RESOURCE}),
        )
    };
    let revoke = json!({"user_id": member, "grant_id": first["grant_id"]});
    let done = answered(&service, post("/grants/revocations", &revoke), StatusCode::OK).await;
    assert_eq!(done, json!({"revoked": true}));
    // A retry, another member's grant and an unknown one end nothing.
    let again = answered(&service, post("/grants/revocations", &revoke), StatusCode::OK).await;
    assert_eq!(again, json!({"revoked": false}));
    let foreign = json!({"user_id": Uuid::max(), "grant_id": second["grant_id"]});
    let foreign = answered(&service, post("/grants/revocations", &foreign), StatusCode::OK).await;
    assert_eq!(foreign, json!({"revoked": false}));
    let unknown = json!({"user_id": member, "grant_id": Uuid::nil()});
    let unknown = answered(&service, post("/grants/revocations", &unknown), StatusCode::OK).await;
    assert_eq!(unknown, json!({"revoked": false}));
    let gone = answered(&service, active(&first), StatusCode::OK).await;
    assert_eq!(gone, json!({"active": false}));
    let kept = answered(&service, active(&second), StatusCode::OK).await;
    assert_eq!(kept["active"], true);
    let malformed = send(&service, post("/grants/revocations", &json!({"user_id": member}))).await;
    assert_eq!(
        (malformed.status, body(&malformed)),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );
    drop_schema(pool, config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_disconnects_and_closed_registration_through_the_rpc() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let (client_id, refreshed) = connected(&public, &service).await;
    let next = refreshed["refresh_token"].as_str().expect("refresh").to_owned();
    let grants = answered(
        &service,
        get("/grants?user_id=00000000-0000-7000-8000-000000000003"),
        StatusCode::OK,
    )
    .await;
    assert_eq!(grants["grants"].as_array().map(Vec::len), Some(1));
    assert_eq!(grants["grants"][0]["client_name"], "Claude");
    assert_eq!(grants["next_cursor"], serde_json::Value::Null);
    // Disconnect, a retry with the same operation, a conflicting reuse.
    let operation = operation_now();
    let disconnect = json!({"operation_id": operation, "user_id": "00000000-0000-7000-8000-000000000003",
                            "client_id": client_id});
    let done = answered(&service, post("/revocations", &disconnect), StatusCode::OK).await;
    assert_eq!(done, json!({"revoked_grants": 1}));
    let again = answered(&service, post("/revocations", &disconnect), StatusCode::OK).await;
    assert_eq!(again, json!({"revoked_grants": 1}));
    let mut conflicting = disconnect.clone();
    conflicting["client_id"] = json!(Uuid::max());
    let conflict = send(&service, post("/revocations", &conflicting)).await;
    assert_eq!(
        (conflict.status, body(&conflict)),
        (StatusCode::CONFLICT, json!({"error": "operation_conflict"}))
    );
    let mut stale = disconnect.clone();
    stale["operation_id"] = json!(Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001));
    let stale = send(&service, post("/revocations", &stale)).await;
    assert_eq!(
        (stale.status, body(&stale)),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}))
    );

    let gone = answered(
        &service,
        post(
            "/introspections",
            &json!({"access_token": refreshed["access_token"], "resource": RESOURCE}),
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(gone, json!({"active": false}));
    let ended =
        send(&service, post("/refreshes", &json!({"client_id": client_id, "refresh_token": next})))
            .await;
    assert_eq!(body(&ended), json!({"error": "invalid_grant"}));

    // `dynamic_registration = false` closes POST /clients, and nothing else.
    let mut closed = delegating("dynamic_registration = false\n");
    closed.database = config.database.clone();
    let Apps { service: closed, .. } = apps(&pool, &closed);
    let refused =
        send(&closed, post("/clients", &json!({"name": "New", "redirect_uris": [REDIRECT]}))).await;
    assert_eq!(
        (refused.status, body(&refused)),
        (StatusCode::FORBIDDEN, json!({"error": "registration_closed"}))
    );
    answered(&closed, get(&format!("/clients/{client_id}")), StatusCode::OK).await;
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_client_lookup_and_authorization_check_through_the_rpc() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { service, .. } = apps(&pool, &config);
    let registered = answered(
        &service,
        post("/clients", &json!({"name": "Claude", "redirect_uris": [REDIRECT]})),
        StatusCode::CREATED,
    )
    .await;
    let client_id = registered["client_id"].as_str().expect("client id").to_owned();
    let fetched = answered(&service, get(&format!("/clients/{client_id}")), StatusCode::OK).await;
    assert_eq!(fetched["origin"], "dynamic");
    let missing = send(&service, get(&format!("/clients/{}", Uuid::max()))).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let check = json!({
        "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT,
        "resource": RESOURCE, "code_challenge": CHALLENGE, "code_challenge_method": "S256",
        "scope": "read write",
    });
    let approved = answered(&service, post("/authorizations/check", &check), StatusCode::OK).await;
    assert_eq!(
        approved,
        json!({"redirect_uri": REDIRECT, "client_name": "Claude", "client_origin": "dynamic"})
    );
    let mut plain = check.clone();
    plain["code_challenge_method"] = json!("plain");
    let refused = send(&service, post("/authorizations/check", &plain)).await;
    assert_eq!(
        (refused.status, body(&refused)),
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_request", "reason": "invalid_challenge", "redirect_uri": REDIRECT})
        )
    );
    let mut several = check.clone();
    several["resource"] = json!([RESOURCE, RESOURCE]);
    let refused = send(&service, post("/authorizations/check", &several)).await;
    assert_eq!(
        body(&refused),
        json!({"error": "invalid_target", "reason": "several_resources", "redirect_uri": REDIRECT})
    );
    // Several resources never reach a redirect for an unknown client or an
    // unmatched redirect URI: no `redirect_uri` comes back.
    let mut unknown = several.clone();
    unknown["client_id"] = json!(Uuid::max());
    let refused = send(&service, post("/authorizations/check", &unknown)).await;
    assert_eq!(body(&refused), json!({"error": "invalid_request", "reason": "unknown_client"}));
    let mut mismatch = several.clone();
    mismatch["redirect_uri"] = json!("https://evil.test/cb");
    let refused = send(&service, post("/authorizations/check", &mismatch)).await;
    assert_eq!(body(&refused), json!({"error": "invalid_request", "reason": "redirect_mismatch"}));
    // An array of one is the same as the string; none is not a request at all.
    let mut one = check.clone();
    one["resource"] = json!([RESOURCE]);
    answered(&service, post("/authorizations/check", &one), StatusCode::OK).await;
    let mut unlisted = check.clone();
    unlisted["resource"] = json!("https://elsewhere.test/mcp");
    let refused = send(&service, post("/authorizations/check", &unlisted)).await;
    assert_eq!(
        body(&refused),
        json!({"error": "invalid_target", "reason": "unlisted_resource", "redirect_uri": REDIRECT})
    );
    let mut missing = check.clone();
    missing.as_object_mut().expect("object").remove("resource");
    let refused = send(&service, post("/authorizations/check", &missing)).await;
    assert_eq!(
        body(&refused),
        json!({"error": "invalid_request", "reason": "missing_resource", "redirect_uri": REDIRECT})
    );

    drop_schema(pool, &config).await;
}

/// An HTTPS server on loopback answering every request with the current
/// reply: `(status, content type, body)`.
struct DocumentServer {
    origin: String,
    hits: Arc<std::sync::atomic::AtomicUsize>,
    reply: Arc<std::sync::Mutex<(u16, &'static str, String)>>,
}

impl DocumentServer {
    async fn start() -> Self {
        use rama::tls::rustls::dep::tokio_rustls;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let acceptor =
            tokio_rustls::TlsAcceptor::from(Arc::clone(&crate::test_support::pki().server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let origin = format!("https://{}", listener.local_addr().expect("addr"));
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let reply = Arc::new(std::sync::Mutex::new((404, "application/json", String::new())));
        let (count, current) = (Arc::clone(&hits), Arc::clone(&reply));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, count, current) =
                    (acceptor.clone(), Arc::clone(&count), Arc::clone(&current));
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                    let mut head = Vec::new();
                    let mut buf = [0; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16_384 {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&buf[..n]),
                        }
                    }
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let (status, content_type, body) = current.lock().expect("reply").clone();
                    let response = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\n\
                         connection: close\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if tls.write_all(response.as_bytes()).await.is_ok() {
                        let _ = tls.shutdown().await;
                    }
                });
            }
        });
        Self { origin, hits, reply }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.origin)
    }

    fn hits(&self) -> usize {
        self.hits.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn serve(&self, status: u16, content_type: &'static str, body: &serde_json::Value) {
        *self.reply.lock().expect("reply") = (status, content_type, body.to_string());
    }
}

fn document(client_id: &str) -> serde_json::Value {
    json!({
        "client_id": client_id, "client_name": "Document Client", "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "none",
    })
}

fn check(client_id: &str) -> Request {
    post(
        "/authorizations/check",
        &json!({
            "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT,
            "resource": RESOURCE, "code_challenge": CHALLENGE, "code_challenge_method": "S256",
            "scope": "read write",
        }),
    )
}

fn local_refusal(reason: &str) -> (StatusCode, serde_json::Value) {
    (StatusCode::BAD_REQUEST, json!({"error": "invalid_request", "reason": reason}))
}

/// Needs both PostgreSQL and the throwaway CA of the HTTPS tests:
///
/// ```sh
/// rm -f target/oidc-test-ca.pem
/// SSL_CERT_FILE=$PWD/target/oidc-test-ca.pem \
///   cargo test -p strongroom-http https_ -- --ignored
/// ```
#[tokio::test]
#[ignore = "needs PostgreSQL 18 and SSL_CERT_FILE pointing at a writable path"]
async fn https_a_metadata_document_is_a_client_through_the_rpc() {
    crate::fetch::UNGUARDED.store(true, std::sync::atomic::Ordering::Relaxed);
    let server = DocumentServer::start().await;
    let mut config = delegating("client_id_metadata_documents = true\n");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let session = session_token(&public).await;

    // The first sight of the URL fetches its document and admits its client.
    let client_id = server.url("/oauth/client.json");
    server.serve(200, "application/json", &document(&client_id));
    let approved = answered(&service, check(&client_id), StatusCode::OK).await;
    assert_eq!(
        approved,
        json!({"redirect_uri": REDIRECT, "client_name": "Document Client",
               "client_origin": "metadata_document"})
    );
    assert_eq!(server.hits(), 1);
    // The second is answered from what was learned.
    answered(&service, check(&client_id), StatusCode::OK).await;
    assert_eq!(server.hits(), 1);

    // From here the URL is the client's identifier on every route.
    let code_request = json!({
        "session_token": session, "client_id": client_id, "redirect_uri": REDIRECT,
        "resource": [RESOURCE], "code_challenge": CHALLENGE, "approved_scope": "read write",
    });
    let issued = answered(&service, post("/codes", &code_request), StatusCode::CREATED).await;
    let exchange = json!({"client_id": client_id, "code": issued["code"], "code_verifier": VERIFIER,
                          "redirect_uri": REDIRECT, "resource": RESOURCE});
    let grant = answered(&service, post("/exchanges", &exchange), StatusCode::OK).await;
    let introspected = answered(
        &service,
        post(
            "/introspections",
            &json!({"access_token": grant["access_token"], "resource": RESOURCE}),
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(introspected["active"], true);
    let refreshed = answered(
        &service,
        post(
            "/refreshes",
            &json!({"client_id": client_id, "refresh_token": grant["refresh_token"]}),
        ),
        StatusCode::OK,
    )
    .await;
    assert!(refreshed["access_token"].as_str().is_some_and(|token| token.starts_with("srd1_")));
    assert_eq!(server.hits(), 1, "tokens fetch nothing");

    // A document that is not about the URL it was fetched from is no client.
    let other = server.url("/other.json");
    let refused = send(&service, check(&other)).await;
    assert_eq!((refused.status, body(&refused)), local_refusal("client_metadata_invalid"));
    // Nor is one that is not JSON, or not there.
    server.serve(200, "text/html", &document(&other));
    let refused = send(&service, check(&other)).await;
    assert_eq!((refused.status, body(&refused)), local_refusal("client_metadata_unavailable"));
    server.serve(404, "application/json", &json!({}));
    let refused = send(&service, check(&other)).await;
    assert_eq!((refused.status, body(&refused)), local_refusal("client_metadata_unavailable"));
    // Failures are not remembered: a document that appears is found.
    server.serve(200, "application/json", &document(&other));
    answered(&service, check(&other), StatusCode::OK).await;

    // A URL no document was admitted under names no client at the token routes.
    let unknown = server.url("/never-seen.json");
    let before = server.hits();
    let refused = send(
        &service,
        post(
            "/exchanges",
            &json!({"client_id": unknown, "code": "sra1_x", "code_verifier": VERIFIER}),
        ),
    )
    .await;
    assert_eq!(
        (refused.status, body(&refused)),
        (StatusCode::UNAUTHORIZED, json!({"error": "invalid_client"}))
    );
    // Identifiers the rules refuse are unknown clients, without a fetch.
    for bad in [format!("{client_id}?v=2"), client_id.replacen("https://", "http://", 1)] {
        let refused = send(&service, check(&bad)).await;
        assert_eq!((refused.status, body(&refused)), local_refusal("unknown_client"), "{bad}");
    }
    assert_eq!(server.hits(), before);

    // A namespace that did not ask for documents fetches nothing.
    let mut closed = delegating("");
    closed.database = config.database.clone();
    let Apps { service: closed, .. } = apps(&pool, &closed);
    let refused = send(&closed, check(&client_id)).await;
    assert_eq!((refused.status, body(&refused)), local_refusal("unknown_client"));
    let refused = send(&closed, post("/codes", &code_request)).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(server.hits(), before);
    drop_schema(pool, &config).await;
}
