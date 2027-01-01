//! Passkey routes: present only for a namespace with `[accounts.*.webauthn]`,
//! per-client admission on the unauthenticated ceremonies, and full
//! ceremonies signed by a software authenticator through the HTTP surface.

use super::*;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use serde_json::{Value, json};
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::prelude::{
    CreationChallengeResponse, RequestChallengeResponse, Url,
};
use webauthn_authenticator_rs::softtoken::SoftToken;

const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");
const ORIGIN: &str = "https://app.example.test";
const WEBAUTHN: &str = "\n[accounts.users.webauthn]\nrp_id = \"example.test\"\n\
                        rp_name = \"Strongroom\"\norigins = [\"https://app.example.test\"]\n";
const LOGIN_BEGIN: &str = "/accounts/users/auth/passkey/begin";
const LOGIN_FINISH: &str = "/accounts/users/auth/passkey/finish";
const FACTOR_BEGIN: &str = "/accounts/users/auth/mfa/passkey/begin";
const FACTOR_FINISH: &str = "/accounts/users/auth/mfa/passkey/finish";
const REGISTER_BEGIN: &str = "/accounts/users/auth/passkey/register/begin";
const REGISTER_FINISH: &str = "/accounts/users/auth/passkey/register/finish";
const REMOVE: &str = "/accounts/users/auth/passkey/remove";
const STEP_UP: &str = "/accounts/users/auth/passkey/step-up/begin";
const ROUTES: [&str; 8] = [
    LOGIN_BEGIN,
    LOGIN_FINISH,
    FACTOR_BEGIN,
    FACTOR_FINISH,
    REGISTER_BEGIN,
    REGISTER_FINISH,
    REMOVE,
    STEP_UP,
];

/// See the core suite: the soft token holds no resident keys, so this plays
/// the browser's part for a discoverable credential; every signature is real.
struct Device(SoftToken);

impl Device {
    fn new() -> Self {
        Self(SoftToken::new(true).expect("soft token").0)
    }

    fn origin() -> Url {
        Url::parse(ORIGIN).expect("origin")
    }

    fn register(&mut self, options: &Value) -> Value {
        let mut options = options.clone();
        let selection = &mut options["publicKey"]["authenticatorSelection"];
        selection["residentKey"] = "discouraged".into();
        selection["requireResidentKey"] = false.into();
        let options: CreationChallengeResponse =
            serde_json::from_value(options).expect("creation options");
        let credential = self.0.do_registration(Self::origin(), options).expect("registration");
        serde_json::to_value(credential).expect("attestation JSON")
    }

    fn sign(&mut self, options: &Value, discoverable: Option<(&str, Uuid)>, verify: bool) -> Value {
        let mut options = options.clone();
        if let Some((id, _)) = discoverable {
            options["publicKey"]["allowCredentials"] = json!([{"type": "public-key", "id": id}]);
        }
        if !verify {
            options["publicKey"]["userVerification"] = "discouraged".into();
        }
        let options: RequestChallengeResponse =
            serde_json::from_value(options).expect("request options");
        let assertion = self.0.do_authentication(Self::origin(), options).expect("assertion");
        let mut assertion = serde_json::to_value(assertion).expect("assertion JSON");
        if let Some((_, user)) = discoverable {
            assertion["response"]["userHandle"] =
                Base64UrlUnpadded::encode_string(user.as_bytes()).into();
        }
        assertion
    }
}

fn post(peer: u8, path: &str, cookie: Option<&str>, body: &Value) -> Request {
    let mut headers = vec![("origin", ORIGIN), ("content-type", "application/json")];
    if let Some(cookie) = cookie {
        headers.push(("cookie", cookie));
    }
    from_peer(
        request(Method::POST, path, &headers, body.to_string()),
        ip(&format!("198.51.100.{peer}")),
    )
}

fn closed_state(webauthn: bool, edit: impl FnOnce(&mut Config)) -> PublicState {
    let extra = if webauthn { WEBAUTHN } else { "" };
    let mut config: Config = format!("{CONFIG}\n{ACCOUNTS}{extra}").parse().expect("config");
    edit(&mut config);
    PublicState::new(closed_pool(), &config).expect("state")
}

#[tokio::test]
async fn passkey_routes_exist_only_for_namespaces_with_webauthn() {
    let app = service(router(closed_state(false, |_| {})));
    for path in ROUTES {
        let reply = send(&app, post(1, path, None, &json!({}))).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    let app = service(router(closed_state(true, |config| {
        config.login_limits.client_burst = u16::MAX.try_into().expect("nonzero");
    })));
    for path in ROUTES {
        let reply = send(&app, post(1, path, None, &json!({}))).await;
        assert_ne!(reply.status, StatusCode::NOT_FOUND, "{path}: {}", reply.text());
        assert_ne!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
        let get = send(&app, request(Method::GET, path, &[], "")).await;
        assert_eq!(get.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
        // Another namespace without webauthn, and the default one, have none.
        for elsewhere in [path.replace("/users/", "/admin/"), path.replace("/accounts/users", "")] {
            let reply = send(&app, post(1, &elsewhere, None, &json!({}))).await;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{elsewhere}");
        }
    }
    // Unknown fields are refused before any database work.
    let reply = send(&app, post(1, LOGIN_FINISH, None, &json!({"extra": 1}))).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.text());
}

#[tokio::test]
async fn unauthenticated_ceremonies_spend_a_per_client_budget() {
    let app = service(router(closed_state(true, |config| {
        let n = |value: u16| value.try_into().expect("nonzero");
        config.login_limits.client_attempts = n(1);
        config.login_limits.client_period_seconds = n(3600);
        config.login_limits.client_burst = n(2);
    })));
    // Two from one client are admitted (they then fail on the closed database).
    for _ in 0..2 {
        let reply = send(&app, post(7, LOGIN_BEGIN, None, &json!({}))).await;
        assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{}", reply.text());
    }
    for path in [LOGIN_BEGIN, FACTOR_BEGIN, LOGIN_FINISH] {
        let reply = send(&app, post(7, path, None, &json!({}))).await;
        assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{path}: {}", reply.text());
        assert!(reply.headers.contains_key(header::RETRY_AFTER), "{path}");
    }
    // Another client has its own budget.
    let reply = send(&app, post(8, LOGIN_BEGIN, None, &json!({}))).await;
    assert_ne!(reply.status, StatusCode::TOO_MANY_REQUESTS, "{}", reply.text());
}

#[tokio::test]
async fn anonymous_ceremonies_share_a_router_wide_budget() {
    let app = service(router(closed_state(true, |config| {
        let n = |value: u16| value.try_into().expect("nonzero");
        config.login_limits.global_attempts = n(1);
        config.login_limits.global_period_seconds = n(3600);
        config.login_limits.global_burst = n(1);
    })));
    let first = send(&app, post(1, LOGIN_BEGIN, None, &json!({}))).await;
    assert_ne!(first.status, StatusCode::TOO_MANY_REQUESTS);
    let second = send(&app, post(2, LOGIN_BEGIN, None, &json!({}))).await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
}

/// The seeded namespace bound to its org and app, with passkeys enabled.
async fn passkey_database() -> (Arc<PublicState>, PgPool, String, Uuid) {
    let (prepared, pool, body) = prepared_database().await;
    let seeded: Value = serde_json::from_str(&body).expect("seed");
    let document = format!(
        "{CONFIG}\n[accounts.users]\ntable = \"users\"\norg_id = \"{}\"\napp_id = \"{}\"\n{WEBAUTHN}",
        seeded["org_id"].as_str().expect("org"),
        seeded["app_id"].as_str().expect("app"),
    );
    let mut config: Config = document.parse().expect("passkey config");
    config.database = prepared.database;
    let n = |value: u16| value.try_into().expect("nonzero");
    config.login_limits.client_burst = n(u16::MAX);
    config.password_change_limits.user_burst = n(u16::MAX);
    config.password_change_limits.global_burst = n(u16::MAX);
    let state = PublicState::new(pool.clone(), &config).expect("state");
    let schema = config.database.schema.to_string();
    let user: Uuid =
        sqlx::query_scalar("SELECT user_id FROM identities WHERE value = 'user@example.com'")
            .fetch_one(&pool)
            .await
            .expect("user");
    (Arc::new(state), pool, schema, user)
}

fn body(reply: &crate::test_support::Reply) -> Value {
    serde_json::from_str(reply.text()).expect("JSON body")
}

/// A password session that registered one passkey over HTTP, step-up first.
struct Enrolled {
    cookie: String,
    device: Device,
    credential: String,
    finished: Value,
}

async fn enroll(
    app: &impl rama::Service<Request, Output = Response, Error = std::convert::Infallible>,
) -> Enrolled {
    let login = send(
        app,
        post(
            1,
            "/accounts/users/auth/login",
            None,
            &json!({"identity_kind": "email", "identity": "user@example.com", "password": "password123"}),
        ),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let cookie = cookie_pair(&login).to_owned();
    let refused = send(app, post(1, REGISTER_BEGIN, Some(&cookie), &json!({}))).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.text());
    let factor = json!({"password": "password123", "second_factor_only": true});
    let factor = body(&send(app, post(1, REGISTER_BEGIN, Some(&cookie), &factor)).await);
    assert_eq!(
        factor["options"]["publicKey"]["authenticatorSelection"]["residentKey"], "discouraged",
        "a second-factor key is asked for no resident credential"
    );
    let begun =
        send(app, post(1, REGISTER_BEGIN, Some(&cookie), &json!({"password": "password123"})))
            .await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.text());
    assert_eq!(begun.headers[header::CACHE_CONTROL], "no-store");
    let begun = body(&begun);
    let mut device = Device::new();
    let attestation = device.register(&begun["options"]);
    let credential = attestation["id"].as_str().expect("id").to_owned();
    let finished = send(
        app,
        post(
            1,
            REGISTER_FINISH,
            Some(&cookie),
            &json!({"ceremony": begun["ceremony"], "attestation": attestation, "label": "laptop"}),
        ),
    )
    .await;
    assert_eq!(finished.status, StatusCode::CREATED, "{}", finished.text());
    let finished = body(&finished);
    assert_eq!(finished["recovery_codes"].as_array().expect("codes").len(), 10);
    Enrolled { cookie, device, credential, finished }
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_passkey_ceremonies_through_http_set_the_session_cookie() {
    let (state, pool, schema, user) = passkey_database().await;
    let app = service(shared_router(&state));
    let Enrolled { cookie, mut device, credential, finished } = enroll(&app).await;

    // Discoverable login without a cookie.
    let begun = send(&app, post(2, LOGIN_BEGIN, None, &json!({}))).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.text());
    assert!(!begun.headers.contains_key(header::SET_COOKIE));
    let begun = body(&begun);
    let assertion = device.sign(&begun["options"], Some((&credential, user)), true);
    let signed_in = send(
        &app,
        post(
            2,
            LOGIN_FINISH,
            None,
            &json!({"ceremony": begun["ceremony"], "assertion": assertion}),
        ),
    )
    .await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());
    let passkey_cookie = cookie_pair(&signed_in).to_owned();
    let session = public_session_id(&signed_in);
    let amr: Vec<String> = sqlx::query_scalar("SELECT amr FROM sessions WHERE id = $1")
        .bind(session)
        .fetch_one(&pool)
        .await
        .expect("amr");
    assert_eq!(amr, ["hwk"]);
    let me =
        send(&app, request(Method::GET, "/accounts/users/me", &[("cookie", &passkey_cookie)], ""))
            .await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text());

    // Password, then passkey as the second factor.
    let challenge = send(
        &app,
        post(
            3,
            "/accounts/users/auth/login",
            None,
            &json!({"identity_kind": "email", "identity": "user@example.com", "password": "password123"}),
        ),
    )
    .await;
    assert_eq!(challenge.status, StatusCode::ACCEPTED, "{}", challenge.text());
    let challenge = body(&challenge)["challenge"].clone();
    let begun = send(&app, post(3, FACTOR_BEGIN, None, &json!({"challenge": challenge}))).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.text());
    let begun = body(&begun);
    let assertion = device.sign(&begun["options"], None, true);
    let factor = send(
        &app,
        post(
            3,
            FACTOR_FINISH,
            None,
            &json!({"challenge": challenge, "ceremony": begun["ceremony"], "assertion": assertion}),
        ),
    )
    .await;
    assert_eq!(factor.status, StatusCode::OK, "{}", factor.text());
    let amr: Vec<String> = sqlx::query_scalar("SELECT amr FROM sessions WHERE id = $1")
        .bind(public_session_id(&factor))
        .fetch_one(&pool)
        .await
        .expect("amr");
    assert_eq!(amr, ["pwd", "hwk"]);

    // Removal through HTTP revokes the passkey's session.
    let id = finished["credential_id"].clone();
    let denied = send(
        &app,
        post(1, REMOVE, Some(&cookie), &json!({"credential_id": id, "password": "password123"})),
    )
    .await;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    let begun = send(&app, post(1, STEP_UP, Some(&cookie), &json!({}))).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.text());
    let begun = body(&begun);
    let removed = send(
        &app,
        post(
            1,
            REMOVE,
            Some(&cookie),
            &json!({
                "credential_id": id, "password": "password123", "ceremony": begun["ceremony"],
                "assertion": device.sign(&begun["options"], None, true)
            }),
        ),
    )
    .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text());
    let me =
        send(&app, request(Method::GET, "/accounts/users/me", &[("cookie", &passkey_cookie)], ""))
            .await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_refused_passkey_ceremonies_are_audited_without_their_payload() {
    let (state, pool, schema, user) = passkey_database().await;
    let app = service(shared_router(&state));
    let Enrolled { cookie, mut device, credential, .. } = enroll(&app).await;
    let begun = body(&send(&app, post(2, LOGIN_BEGIN, None, &json!({}))).await);
    let unverified = device.sign(&begun["options"], Some((&credential, user)), false);
    let ceremony = begun["ceremony"].as_str().expect("ceremony").to_owned();
    let reply = send(
        &app,
        post(2, LOGIN_FINISH, None, &json!({"ceremony": ceremony, "assertion": unverified})),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    assert!(!reply.headers.contains_key(header::SET_COOKIE));
    let rejected: Vec<(Option<Uuid>, String)> = sqlx::query_as(
        "SELECT user_id, meta::text FROM events WHERE event_type = 'PasskeyRejected' ORDER BY at, id",
    )
    .fetch_all(&pool)
    .await
    .expect("rejections");
    // Enrollment's step-up without a password, then this unverified login.
    let metas: Vec<Value> =
        rejected.iter().map(|(_, meta)| serde_json::from_str(meta).expect("meta")).collect();
    assert!(rejected.iter().all(|(user, _)| user.is_none()), "{rejected:?}");
    assert_eq!(
        metas,
        [
            json!({"reason": REGISTER_BEGIN.trim_start_matches("/accounts/users")}),
            json!({"reason": LOGIN_FINISH.trim_start_matches("/accounts/users")}),
        ]
    );
    let everything: String =
        sqlx::query_scalar("SELECT coalesce(string_agg(meta::text, ' '), '') FROM events")
            .fetch_one(&pool)
            .await
            .expect("event meta");
    for secret in [ceremony.as_str(), credential.as_str(), &user.to_string()] {
        assert!(!everything.contains(secret), "event meta leaks {secret}: {everything}");
    }
    // A wrong step-up on registration is audited too.
    let reply =
        send(&app, post(1, REGISTER_BEGIN, Some(&cookie), &json!({"password": "nope"}))).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.text());
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT meta->>'reason' FROM events WHERE event_type = 'PasskeyRejected' ORDER BY at, id",
    )
    .fetch_all(&pool)
    .await
    .expect("reasons");
    assert_eq!(
        reasons,
        ["/auth/passkey/register/begin", "/auth/passkey/finish", "/auth/passkey/register/begin"]
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_many_clients_begin_without_a_per_app_cap() {
    let (prepared, pool, body) = prepared_database().await;
    let seeded: Value = serde_json::from_str(&body).expect("seed");
    let document = format!(
        "{CONFIG}\n[accounts.users]\ntable = \"users\"\norg_id = \"{}\"\napp_id = \"{}\"\n{WEBAUTHN}",
        seeded["org_id"].as_str().expect("org"),
        seeded["app_id"].as_str().expect("app"),
    );
    let mut config: Config = document.parse().expect("passkey config");
    config.database = prepared.database;
    let n = |value: u16| value.try_into().expect("nonzero");
    // One request per client, a router-wide budget wide enough for all of them.
    config.login_limits.client_attempts = n(1);
    config.login_limits.client_period_seconds = n(3600);
    config.login_limits.client_burst = n(1);
    config.login_limits.global_burst = n(u16::MAX);
    let schema = config.database.schema.to_string();
    let state = Arc::new(PublicState::new(pool.clone(), &config).expect("state"));
    let app = service(shared_router(&state));
    for peer in 1..=200 {
        let reply = send(&app, post(peer, LOGIN_BEGIN, None, &json!({}))).await;
        assert_eq!(reply.status, StatusCode::OK, "client {peer}: {}", reply.text());
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tokens WHERE kind = 'webauthn_authentication' AND user_id IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("ceremonies");
    assert_eq!(live, 200);
    // What does refuse is the per-client budget.
    let again = send(&app, post(1, LOGIN_BEGIN, None, &json!({}))).await;
    assert_eq!(again.status, StatusCode::TOO_MANY_REQUESTS, "{}", again.text());
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_registration_display_names_are_validated_over_http() {
    let (state, pool, schema, _) = passkey_database().await;
    let app = service(shared_router(&state));
    let login = send(
        &app,
        post(
            1,
            "/accounts/users/auth/login",
            None,
            &json!({"identity_kind": "email", "identity": "user@example.com", "password": "password123"}),
        ),
    )
    .await;
    let cookie = cookie_pair(&login).to_owned();
    for bad in [json!(""), json!(" "), json!("a\u{0}b"), json!("x".repeat(129))] {
        let reply = send(
            &app,
            post(
                1,
                REGISTER_BEGIN,
                Some(&cookie),
                &json!({"password": "password123", "display_name": bad}),
            ),
        )
        .await;
        assert_eq!(reply.status, 400, "{bad}: {}", reply.text());
    }
    let wrong_type = send(
        &app,
        post(
            1,
            REGISTER_BEGIN,
            Some(&cookie),
            &json!({"password": "password123", "display_name": 7}),
        ),
    )
    .await;
    assert_eq!(wrong_type.status, StatusCode::BAD_REQUEST, "{}", wrong_type.text());
    let none: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tokens").fetch_one(&pool).await.expect("tokens");
    assert_eq!(none, 0, "no ceremony for a refused name");
    let begun = send(
        &app,
        post(
            1,
            REGISTER_BEGIN,
            Some(&cookie),
            &json!({"password": "password123", "display_name": "Work laptop"}),
        ),
    )
    .await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.text());
    let user = &body(&begun)["options"]["publicKey"]["user"];
    assert_eq!(
        (user["name"].as_str(), user["displayName"].as_str()),
        (Some("user@example.com"), Some("Work laptop"))
    );
    drop_schema(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_http_step_up_is_bound_to_the_session_that_began_it() {
    let (state, pool, schema, _) = passkey_database().await;
    let app = service(shared_router(&state));
    let Enrolled { cookie, mut device, finished, .. } = enroll(&app).await;
    let login = send(
        &app,
        post(
            2,
            "/accounts/users/auth/login",
            None,
            &json!({"identity_kind": "email", "identity": "user@example.com", "password": "password123"}),
        ),
    )
    .await;
    assert_eq!(login.status, StatusCode::ACCEPTED, "an enrolled member needs the factor");
    // Step-up needs a session.
    let anonymous = send(&app, post(1, STEP_UP, None, &json!({}))).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{}", anonymous.text());
    // A second session of the same member.
    let factor =
        send(&app, post(2, FACTOR_BEGIN, None, &json!({"challenge": body(&login)["challenge"]})))
            .await;
    assert_eq!(factor.status, StatusCode::OK, "{}", factor.text());
    let factor = body(&factor);
    let other = send(
        &app,
        post(
            2,
            FACTOR_FINISH,
            None,
            &json!({"challenge": body(&login)["challenge"], "ceremony": factor["ceremony"],
                    "assertion": device.sign(&factor["options"], None, true)}),
        ),
    )
    .await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
    let other_cookie = cookie_pair(&other).to_owned();
    // Signed after the second login, so its counter is the newest.
    let begun = send(&app, post(1, STEP_UP, Some(&cookie), &json!({}))).await;
    assert_eq!(begun.status, StatusCode::OK, "{}", begun.text());
    let begun = body(&begun);
    let assertion = device.sign(&begun["options"], None, true);
    let remove = |cookie: &str| {
        post(
            1,
            REMOVE,
            Some(cookie),
            &json!({
                "credential_id": finished["credential_id"], "password": "password123",
                "ceremony": begun["ceremony"], "assertion": assertion,
            }),
        )
    };
    // The ceremony of the first session does not serve the second, nor is it spent.
    let refused = send(&app, remove(&other_cookie)).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.text());
    let removed = send(&app, remove(&cookie)).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text());
    let replay = send(&app, remove(&cookie)).await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED, "{}", replay.text());
    drop_schema(&pool, &schema).await;
}
