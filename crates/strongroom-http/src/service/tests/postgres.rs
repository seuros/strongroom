//! Registration, verification links, the grace policy and the feed through the
//! real routers against a disposable PostgreSQL 18 schema.

use super::*;
use serde_json::json;
use sqlx::PgPool;

use crate::public::{self, PublicState};
use crate::test_support::request;

const SEED: &str = include_str!("../../../tests/fixtures/account_principals.sql");

/// A disposable schema at the latest version, seeded with both namespaces.
/// Disambiguates schemas: the clock alone can repeat between parallel tests.
static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub(super) async fn prepared(config: &mut Config) -> PgPool {
    config.database.url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable URL");
    let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    config.database.schema = strongroom_core::config::SchemaName::new(format!(
        "strongroom_service_{}_{serial}",
        Timestamp::now().as_nanosecond(),
    ))
    .expect("schema");
    let pool = strongroom_core::db::pool::connect(&config.database).await.expect("connect");
    strongroom_core::db::migrations::run(&pool, &config.database.schema).await.expect("migrate");
    let hash =
        strongroom_core::auth::password::hash_password("seeded-password").await.expect("hash");
    let seeded: i64 = sqlx::query_scalar(SEED)
        .bind(&hash)
        .bind(&hash)
        .fetch_one(&pool)
        .await
        .expect("synthetic namespaces");
    assert_eq!(seeded, 2);
    pool
}

pub(super) async fn drop_schema(pool: PgPool, config: &Config) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

pub(super) struct Apps<P, S> {
    pub(super) public: P,
    pub(super) service: S,
}

pub(super) fn apps(
    pool: &PgPool,
    config: &Config,
) -> Apps<
    impl rama::Service<Request, Output = Response, Error = Infallible>,
    impl rama::Service<Request, Output = Response, Error = Infallible>,
> {
    let public = PublicState::new(pool.clone(), config).expect("public state");
    let metrics = public.metrics();
    let service = ServiceState::new(pool.clone(), config, &keys(), metrics).expect("service");
    Apps { public: crate::service(public::router(public)), service: served(service) }
}

fn registration(external_id: &str, identity: &str, password: &str) -> String {
    json!({
        "external_id": external_id, "identity_kind": "email",
        "identity": identity, "password": password,
    })
    .to_string()
}

pub(super) fn body(reply: &Reply) -> serde_json::Value {
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store", "{}", reply.text());
    serde_json::from_str(reply.text()).expect("JSON body")
}

pub(super) fn login(identity: &str, password: &str) -> Request {
    let body = json!({ "identity_kind": "email", "identity": identity, "password": password });
    request(Method::POST, "/accounts/users/auth/login", &[], body.to_string())
}

/// `POST /accounts/users/verify` from the application's page, as its button sends it.
fn confirm(token: &str) -> Request {
    let body = json!({ "token": token }).to_string();
    request(Method::POST, "/accounts/users/verify", &[("origin", "https://app.example.test")], body)
}

pub(super) fn bearer(reply: &Reply) -> String {
    let cookie = reply.headers[header::SET_COOKIE].to_str().expect("cookie");
    let pair = cookie.split(';').next().expect("pair");
    format!("Bearer {}", pair.split_once('=').expect("token").1)
}

async fn me(
    public: &impl rama::Service<Request, Output = Response, Error = Infallible>,
    bearer: &str,
) -> serde_json::Value {
    let reply =
        send(public, request(Method::GET, "/accounts/users/me", &[("authorization", bearer)], ""))
            .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    body(&reply)
}

/// Registers one principal, then proves replay, conflicts and the password
/// policy on the same external ID and identity. Returns the receipt.
async fn register_once(
    service: &impl rama::Service<Request, Output = Response, Error = Infallible>,
) -> serde_json::Value {
    let registrations = "/accounts/users/service/registrations";
    let created = send(
        service,
        call(
            Method::POST,
            registrations,
            &[],
            registration("app-7", "New@Example.test", "correct horse battery"),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let receipt = body(&created);
    let mut keys: Vec<&str> =
        receipt.as_object().expect("object").keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["identity_id", "identity_state", "user_id"]);
    assert_eq!(receipt["identity_state"], "Unverified");
    let replayed = send(
        service,
        call(
            Method::POST,
            registrations,
            &[],
            registration("app-7", " new@example.TEST", "another password"),
        ),
    )
    .await;
    assert_eq!((replayed.status, body(&replayed)), (StatusCode::OK, receipt.clone()));
    for (request_body, status, expected) in [
        (
            registration("app-7", "other@example.test", "correct horse battery"),
            StatusCode::CONFLICT,
            json!({"error": "binding_conflict"}),
        ),
        (
            registration("app-8", "new@example.test", "correct horse battery"),
            StatusCode::CONFLICT,
            json!({"error": "identity_taken"}),
        ),
        (
            registration("app-9", "same@example.test", "correct horse battery"),
            StatusCode::CONFLICT,
            json!({"error": "identity_taken"}),
        ),
        (
            registration("app-10", "weak@example.test", "weak"),
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "invalid_password", "reason": "too_short"}),
        ),
    ] {
        let reply =
            send(service, call(Method::POST, registrations, &[], request_body.clone())).await;
        assert_eq!((reply.status, body(&reply)), (status, expected), "{request_body}");
    }
    receipt
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_registration_verification_and_feed_through_both_listeners() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let receipt = register_once(&service).await;

    // No grace: an unverified identity cannot log in, whatever its password.
    let refused = send(&public, login("new@example.test", "correct horse battery")).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.text(), r#"{"error":"invalid credentials"}"#);

    let verifications = "/accounts/users/service/verifications";
    let user = json!({ "user_id": receipt["user_id"] }).to_string();
    let issued = send(&service, call(Method::POST, verifications, &[], user.clone())).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text());
    let link = body(&issued);
    let token = link["token"].as_str().expect("token");
    assert!(token.starts_with("srv1_") && token.len() == 48, "{token}");
    assert!(link["expires_at"].as_str().is_some_and(|at| at.parse::<Timestamp>().is_ok()));
    let unknown = json!({ "user_id": Uuid::max() }).to_string();
    let missing = send(&service, call(Method::POST, verifications, &[], unknown)).await;
    assert_eq!(
        (missing.status, body(&missing)),
        (StatusCode::NOT_FOUND, json!({"error": "not found"}))
    );

    // What a mail scanner does with a link: nothing it sends verifies.
    let scanned =
        send(&public, request(Method::GET, &format!("/accounts/users/verify/{token}"), &[], ""))
            .await;
    assert_eq!(scanned.status, StatusCode::NOT_FOUND);
    let mut no_intent = confirm(token);
    no_intent.headers_mut().remove("x-strongroom-request");
    assert_eq!(send(&public, no_intent).await.status, StatusCode::FORBIDDEN);
    let state: String =
        sqlx::query_scalar("SELECT state FROM identities WHERE value = 'new@example.test'")
            .fetch_one(&pool)
            .await
            .expect("identity");
    assert_eq!(state, "Unverified", "only the confirmation verifies");
    for status in ["verified", "already_verified"] {
        let confirmed = send(&public, confirm(token)).await;
        assert_eq!(confirmed.status, StatusCode::OK, "{}", confirmed.text());
        assert_eq!(body(&confirmed), json!({ "status": status }));
        assert_eq!(
            confirmed.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://app.example.test"
        );
    }
    let actor: String =
        sqlx::query_scalar("SELECT actor_type FROM events WHERE event_type = 'IdentityVerify'")
            .fetch_one(&pool)
            .await
            .expect("verify event");
    assert_eq!(actor, "link");
    let again = send(&service, call(Method::POST, verifications, &[], user)).await;
    assert_eq!(
        (again.status, body(&again)),
        (StatusCode::CONFLICT, json!({"error": "already_verified"}))
    );

    let logged_in = send(&public, login("new@example.test", "correct horse battery")).await;
    assert_eq!(logged_in.status, StatusCode::OK, "{}", logged_in.text());
    assert_eq!(body(&logged_in)["identity_verified"], true);
    assert_eq!(me(&public, &bearer(&logged_in)).await["identity_verified"], true);

    let feed = send(&service, call(Method::GET, "/accounts/users/service/events", &[], "")).await;
    assert_eq!(feed.status, StatusCode::OK, "{}", feed.text());
    let feed = body(&feed);
    let types: Vec<&str> = feed["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|event| event["type"].as_str().expect("type"))
        .collect();
    assert_eq!(types, ["Register", "VerificationIssue", "IdentityVerify"]);
    let first = &feed["events"][0];
    let mut fields: Vec<&str> =
        first.as_object().expect("event").keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, ["at", "id", "identity_id", "meta", "type", "user_id"]);
    assert_eq!(
        (&first["user_id"], &first["identity_id"]),
        (&receipt["user_id"], &receipt["identity_id"])
    );
    assert!(!feed.to_string().contains(token) && !feed.to_string().contains("argon2"));
    let next = feed["next"].as_str().expect("cursor");
    let drained = send(
        &service,
        call(
            Method::GET,
            &format!("/accounts/users/service/events?after={next}&limit=10"),
            &[],
            "",
        ),
    )
    .await;
    assert_eq!(body(&drained), json!({ "events": [], "next": null, "oldest_at": first["at"] }));
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_squatted_registrations_can_be_cancelled_until_verified() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let registrations = "/accounts/users/service/registrations";
    let cancel = "/accounts/users/service/registrations/cancel";
    let squat = registration("app-1", "victim@example.test", "correct horse battery");
    let created = send(&service, call(Method::POST, registrations, &[], squat.clone())).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    // A replay is answered from its receipt, before the password policy.
    let weak = registration("app-1", "victim@example.test", "weak");
    let replayed = send(&service, call(Method::POST, registrations, &[], weak)).await;
    assert_eq!((replayed.status, body(&replayed)), (StatusCode::OK, body(&created)));

    let by_id = json!({ "external_id": "app-1" }).to_string();
    for (status, expected) in [
        (StatusCode::OK, json!({ "status": "cancelled" })),
        (StatusCode::NOT_FOUND, json!({ "error": "not found" })),
    ] {
        let reply = send(&service, call(Method::POST, cancel, &[], by_id.clone())).await;
        assert_eq!((reply.status, body(&reply)), (status, expected));
    }
    // The address is the owner's to register now; once verified, it stays.
    let owned = send(&service, call(Method::POST, registrations, &[], squat)).await;
    assert_eq!(owned.status, StatusCode::CREATED, "{}", owned.text());
    let user = json!({ "user_id": body(&owned)["user_id"] }).to_string();
    let issued =
        send(&service, call(Method::POST, "/accounts/users/service/verifications", &[], user))
            .await;
    let token = body(&issued)["token"].as_str().expect("token").to_owned();
    assert_eq!(send(&public, confirm(&token)).await.status, StatusCode::OK);
    let late = send(&service, call(Method::POST, cancel, &[], by_id)).await;
    assert_eq!(
        (late.status, body(&late)),
        (StatusCode::CONFLICT, json!({ "error": "already_verified" }))
    );
    let feed = send(&service, call(Method::GET, "/accounts/users/service/events", &[], "")).await;
    let types: Vec<String> = body(&feed)["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|event| event["type"].as_str().expect("type").to_owned())
        .collect();
    assert_eq!(
        types,
        ["Register", "RegistrationCancel", "Register", "VerificationIssue", "IdentityVerify"]
    );
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_grace_admits_unverified_logins_and_expired_links_say_so() {
    let mut config: Config = format!(
        "{BASE}\n{}",
        ACCOUNTS.replace("register = true", "register = true\nunverified_grace_hours = 1")
    )
    .parse()
    .expect("graced namespace");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let created = send(
        &service,
        call(
            Method::POST,
            "/accounts/users/service/registrations",
            &[],
            registration("app-1", "graced@example.test", "correct horse battery"),
        ),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let logged_in = send(&public, login("graced@example.test", "correct horse battery")).await;
    assert_eq!(logged_in.status, StatusCode::OK, "{}", logged_in.text());
    assert_eq!(body(&logged_in)["identity_verified"], false);
    let session = bearer(&logged_in);
    assert_eq!(me(&public, &session).await["identity_verified"], false);
    let rotated = send(
        &public,
        request(Method::POST, "/accounts/users/auth/rotate", &[("authorization", &session)], ""),
    )
    .await;
    assert_eq!(
        (rotated.status, body(&rotated)["identity_verified"].clone()),
        (StatusCode::OK, json!(false))
    );
    // Nobody has proven they own an unverified address, so knowing its
    // password proves nothing: a change is refused and nothing changes.
    let successor = bearer(&rotated);
    let change = json!({
        "current_password": "correct horse battery", "new_password": "a squatter's choice",
    });
    let refused = send(
        &public,
        request(
            Method::POST,
            "/accounts/users/auth/password",
            &[("authorization", &successor)],
            change.to_string(),
        ),
    )
    .await;
    assert_eq!(
        (refused.status, body(&refused)),
        (StatusCode::CONFLICT, json!({"error": "identity_unverified"}))
    );
    assert!(!refused.headers.contains_key(header::SET_COOKIE));
    assert_eq!(me(&public, &successor).await["identity_verified"], false);
    let unchanged = send(&public, login("graced@example.test", "correct horse battery")).await;
    assert_eq!(unchanged.status, StatusCode::OK, "the password is unchanged");

    let user = json!({ "user_id": body(&created)["user_id"] }).to_string();
    let issued =
        send(&service, call(Method::POST, "/accounts/users/service/verifications", &[], user))
            .await;
    let token = body(&issued)["token"].as_str().expect("token").to_owned();
    sqlx::query("UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .expect("expire the link");
    let expired = send(&public, confirm(&token)).await;
    assert_eq!(
        (expired.status, body(&expired)),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_token", "reason": "expired"}))
    );
    let state: String =
        sqlx::query_scalar("SELECT state FROM identities WHERE value = 'graced@example.test'")
            .fetch_one(&pool)
            .await
            .expect("identity");
    assert_eq!(state, "Unverified", "an expired link changes nothing");
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_a_cursor_ahead_of_the_database_is_refused() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { service, .. } = apps(&pool, &config);
    // A cursor from a later point in the database's history (a restore, a
    // failover) is refused so the consumer can start over.
    let ahead = "AX__________AAAAAAAAAAAAAAAAAAAAAA";
    assert!(ahead.parse::<EventCursor>().is_ok());
    let refused = send(
        &service,
        call(Method::GET, &format!("/accounts/users/service/events?after={ahead}"), &[], ""),
    )
    .await;
    assert_eq!(
        (refused.status, body(&refused)),
        (StatusCode::CONFLICT, json!({"error": "cursor_ahead"}))
    );
    drop_schema(pool, &config).await;
}

/// A recovery link for `identity` in the users namespace, as the service API answers it.
async fn recovery_link(
    service: &impl rama::Service<Request, Output = Response, Error = Infallible>,
    identity: &str,
) -> serde_json::Value {
    let ask = json!({ "identity_kind": "email", "identity": identity }).to_string();
    let issued =
        send(service, call(Method::POST, "/accounts/users/service/recoveries", &[], ask)).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text());
    body(&issued)
}

/// `POST /accounts/users/recovery` from the application's page.
fn recovering(token: &str, password: &str) -> Request {
    let body = json!({ "token": token, "password": password }).to_string();
    request(
        Method::POST,
        "/accounts/users/recovery",
        &[("origin", "https://app.example.test")],
        body,
    )
}

async fn status_of(
    public: &impl rama::Service<Request, Output = Response, Error = Infallible>,
    req: Request,
) -> StatusCode {
    send(public, req).await.status
}

fn me_with(bearer: &str) -> Request {
    request(Method::GET, "/accounts/users/me", &[("authorization", bearer)], "")
}

/// The types in the users namespace's feed, in order.
async fn feed_types(
    service: &impl rama::Service<Request, Output = Response, Error = Infallible>,
) -> (Vec<String>, String) {
    let feed =
        send(service, call(Method::GET, "/accounts/users/service/events?limit=500", &[], "")).await;
    assert_eq!(feed.status, StatusCode::OK, "{}", feed.text());
    let feed = body(&feed);
    let types = feed["events"]
        .as_array()
        .expect("events")
        .iter()
        .map(|event| event["type"].as_str().expect("type").to_owned())
        .collect();
    (types, feed.to_string())
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_recovery_completes_once_ends_every_session_and_refuses_unverified_addresses() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    // The seeded principal, with two live sessions.
    let first = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    let second = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    let link = recovery_link(&service, " Same@Example.TEST").await;
    let mut fields: Vec<&str> =
        link.as_object().expect("object").keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, ["expires_at", "token", "user_id"]);
    let token = link["token"].as_str().expect("token").to_owned();
    assert!(token.starts_with("srr1_") && token.len() == 48, "{token}");
    assert_eq!(link["user_id"], me(&public, &first).await["user_id"]);
    let expires_at: Timestamp = link["expires_at"].as_str().expect("expiry").parse().expect("time");
    let lifetime = expires_at.duration_since(Timestamp::now()).as_secs();
    assert!((29 * 60..=30 * 60).contains(&lifetime), "{lifetime}s: the 30-minute default");
    for (ask, status, expected) in [
        (
            json!({"identity_kind": "email", "identity": "nobody@example.test"}),
            StatusCode::NOT_FOUND,
            json!({"error": "not found"}),
        ),
        (
            json!({"identity_kind": "username", "identity": "same@example.test"}),
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid recovery request"}),
        ),
    ] {
        let reply = send(
            &service,
            call(Method::POST, "/accounts/users/service/recoveries", &[], ask.to_string()),
        )
        .await;
        assert_eq!((reply.status, body(&reply)), (status, expected), "{ask}");
    }

    // A refused password, or a request without intent, leaves the link unused.
    let weak = send(&public, recovering(&token, "weak")).await;
    assert_eq!(
        (weak.status, body(&weak)),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "invalid_password", "reason": "too_short"})
        )
    );
    let mut no_intent = recovering(&token, "staple battery horse");
    no_intent.headers_mut().remove("x-strongroom-request");
    assert_eq!(status_of(&public, no_intent).await, StatusCode::FORBIDDEN);
    me(&public, &first).await;
    let recovered = send(&public, recovering(&token, "staple battery horse")).await;
    assert_eq!(recovered.status, StatusCode::OK, "{}", recovered.text());
    assert_eq!(body(&recovered), json!({ "status": "recovered" }));
    assert_eq!(recovered.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example.test");
    let again = send(&public, recovering(&token, "staple battery horse")).await;
    assert_eq!(
        (again.status, body(&again)),
        (StatusCode::BAD_REQUEST, json!({"error": "invalid_token", "reason": "invalid"}))
    );
    for session in [&first, &second] {
        assert_eq!(status_of(&public, me_with(session)).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        status_of(&public, login("same@example.test", "seeded-password")).await,
        StatusCode::UNAUTHORIZED
    );
    let renewed = send(&public, login("same@example.test", "staple battery horse")).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.text());
    // The admin namespace's principal with the same address is another one.
    let admin = json!({
        "identity_kind": "email", "identity": "same@example.test", "password": "seeded-password",
    });
    let admin = request(Method::POST, "/accounts/admin/auth/login", &[], admin.to_string());
    assert_eq!(status_of(&public, admin).await, StatusCode::OK);

    // A registration whose address was never verified may be anyone's: no
    // link, so its registrant's preparations never reach the mailbox's owner.
    register_once(&service).await;
    let ask = json!({ "identity_kind": "email", "identity": "new@example.test" }).to_string();
    let refused =
        send(&service, call(Method::POST, "/accounts/users/service/recoveries", &[], ask)).await;
    assert_eq!(
        (refused.status, body(&refused)),
        (StatusCode::CONFLICT, json!({"error": "identity_unverified"}))
    );

    let (types, text) = feed_types(&service).await;
    for kind in ["RecoveryIssue", "RecoveryComplete", "Revoke"] {
        assert!(types.iter().any(|found| found == kind), "{kind} in {types:?}");
    }
    assert_eq!(types.iter().filter(|kind| *kind == "RecoveryIssue").count(), 1);
    assert_eq!(types.iter().filter(|kind| *kind == "RecoveryComplete").count(), 1);
    assert!(!text.contains(&token) && !text.contains(&token[5..]) && !text.contains("argon2"));
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_a_registration_without_a_password_gets_its_first_through_recovery() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let registrations = "/accounts/users/service/registrations";
    let omitted = json!({
        "external_id": "app-21", "identity_kind": "email", "identity": "Bare@Example.test",
    });
    let created = send(&service, call(Method::POST, registrations, &[], omitted.to_string())).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let receipt = body(&created);
    assert_eq!(receipt["identity_state"], "Unverified");
    // A replay, with a null password or with one, is the same receipt.
    let mut nulled = omitted.clone();
    nulled["password"] = serde_json::Value::Null;
    for replay in [nulled.to_string(), registration("app-21", "bare@example.test", "any password")]
    {
        let replayed = send(&service, call(Method::POST, registrations, &[], replay)).await;
        assert_eq!((replayed.status, body(&replayed)), (StatusCode::OK, receipt.clone()));
    }
    // A null password registers without one too; an empty one is refused.
    let mut other = nulled.clone();
    other["external_id"] = "app-22".into();
    other["identity"] = "nulled@example.test".into();
    let created = send(&service, call(Method::POST, registrations, &[], other.to_string())).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let empty = send(
        &service,
        call(Method::POST, registrations, &[], registration("app-23", "empty@example.test", "")),
    )
    .await;
    assert_eq!(
        (empty.status, body(&empty)),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "invalid_password", "reason": "too_short"})
        )
    );
    let credentials: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM credentials c JOIN identities i ON i.user_id = c.user_id
         WHERE i.value IN ('bare@example.test', 'nulled@example.test', 'empty@example.test')",
    )
    .fetch_one(&pool)
    .await
    .expect("credentials");
    assert_eq!(credentials, 0);

    // Verified, it still has no password: every login is the wrong-password answer.
    let verifications = "/accounts/users/service/verifications";
    let user = json!({ "user_id": receipt["user_id"] }).to_string();
    let issued = send(&service, call(Method::POST, verifications, &[], user)).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.text());
    let token = body(&issued)["token"].as_str().expect("token").to_owned();
    assert_eq!(body(&send(&public, confirm(&token)).await), json!({ "status": "verified" }));
    for password in ["", "correct horse battery"] {
        let refused = send(&public, login("bare@example.test", password)).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.text(), r#"{"error":"invalid credentials"}"#);
    }

    let link = recovery_link(&service, "bare@example.test").await;
    assert_eq!(link["user_id"], receipt["user_id"]);
    let token = link["token"].as_str().expect("token");
    let recovered = send(&public, recovering(token, "staple battery horse")).await;
    assert_eq!(recovered.status, StatusCode::OK, "{}", recovered.text());
    assert_eq!(body(&recovered), json!({ "status": "recovered" }));
    let session = send(&public, login("bare@example.test", "staple battery horse")).await;
    assert_eq!(session.status, StatusCode::OK, "{}", session.text());
    assert_eq!(me(&public, &bearer(&session)).await["user_id"], receipt["user_id"]);

    let metas: Vec<(String, String)> = sqlx::query_as(
        "SELECT event_type, meta::text FROM events WHERE user_id = $1
           AND event_type IN ('Register', 'RecoveryComplete') ORDER BY xact_id, id",
    )
    .bind(receipt["user_id"].as_str().expect("user").parse::<Uuid>().expect("uuid"))
    .fetch_all(&pool)
    .await
    .expect("events");
    let metas: Vec<(String, serde_json::Value)> = metas
        .into_iter()
        .map(|(kind, meta)| (kind, serde_json::from_str(&meta).expect("meta")))
        .collect();
    assert_eq!(metas.len(), 2, "{metas:?}");
    assert_eq!(metas[0], ("Register".to_owned(), json!({ "credential_id": null })));
    assert_eq!(metas[1].0, "RecoveryComplete");
    assert_eq!(metas[1].1["revoked_credential_id"], serde_json::Value::Null);
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_password_change_rotates_the_caller_onto_the_new_password_and_ends_the_rest() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let first = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    let second = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    let changing = |session: &str, current: &str, new: &str| {
        let body = json!({ "current_password": current, "new_password": new }).to_string();
        // The application's server: no Origin, just the intent header.
        request(Method::POST, "/accounts/users/auth/password", &[("authorization", session)], body)
    };
    let wrong = send(&public, changing(&first, "not-the-password", "staple battery horse")).await;
    assert_eq!(
        (wrong.status, body(&wrong)),
        (StatusCode::UNAUTHORIZED, json!({"error": "invalid credentials"}))
    );
    assert!(!wrong.headers.contains_key(header::SET_COOKIE));
    let weak = send(&public, changing(&first, "seeded-password", "weak")).await;
    assert_eq!(
        (weak.status, body(&weak)),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "invalid_password", "reason": "too_short"})
        )
    );
    let before = me(&public, &first).await;
    me(&public, &second).await;

    let changed = send(&public, changing(&first, "seeded-password", "staple battery horse")).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    let metadata = body(&changed);
    let mut fields: Vec<&str> =
        metadata.as_object().expect("object").keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        ["app_id", "expires_at", "identity_verified", "org_id", "session_id", "user_id"]
    );
    assert!(!changed.text().contains("sr1_"), "the token travels in Set-Cookie only");
    let current = bearer(&changed);
    let continued = me(&public, &current).await;
    assert_eq!(continued["session_id"], metadata["session_id"]);
    assert_eq!(continued["user_id"], before["user_id"]);
    assert_ne!(continued["session_id"], before["session_id"]);
    for retired in [&first, &second] {
        assert_eq!(status_of(&public, me_with(retired)).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        status_of(&public, login("same@example.test", "seeded-password")).await,
        StatusCode::UNAUTHORIZED
    );

    // A browser on the application's page changes it with its cookie.
    let cookie = send(&public, login("same@example.test", "staple battery horse")).await;
    let pair = cookie.headers[header::SET_COOKIE]
        .to_str()
        .expect("cookie")
        .split(';')
        .next()
        .expect("pair")
        .to_owned();
    let body_text =
        json!({ "current_password": "staple battery horse", "new_password": "a third passphrase" })
            .to_string();
    let browser = send(
        &public,
        request(
            Method::POST,
            "/accounts/users/auth/password",
            &[("cookie", &pair), ("origin", "https://app.example.test")],
            body_text,
        ),
    )
    .await;
    assert_eq!(browser.status, StatusCode::OK, "{}", browser.text());
    assert_eq!(browser.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://app.example.test");
    assert_ne!(
        browser.headers[header::SET_COOKIE].to_str().expect("cookie").split(';').next(),
        Some(pair.as_str())
    );
    me(&public, &bearer(&browser)).await;
    assert_eq!(status_of(&public, me_with(&current)).await, StatusCode::UNAUTHORIZED);
    let (types, _) = feed_types(&service).await;
    assert_eq!(types.iter().filter(|kind| *kind == "PasswordChange").count(), 2, "{types:?}");
    drop_schema(pool, &config).await;
}

/// A `{"user_id"}` call to one of the account control routes.
async fn control(
    service: &impl rama::Service<Request, Output = Response, Error = Infallible>,
    route: &str,
    user: &serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let path = format!("/accounts/users/service/{route}");
    let reply =
        send(service, call(Method::POST, &path, &[], json!({ "user_id": user }).to_string())).await;
    (reply.status, body(&reply))
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_suspension_ends_public_sessions_until_reinstated() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let first = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    let second = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    let user = me(&public, &first).await["user_id"].clone();

    assert_eq!(
        control(&service, "suspensions", &user).await,
        (StatusCode::OK, json!({"state": "Suspended", "changed": true, "revoked_sessions": 2}))
    );
    for session in [&first, &second] {
        assert_eq!(status_of(&public, me_with(session)).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        status_of(&public, login("same@example.test", "seeded-password")).await,
        StatusCode::UNAUTHORIZED
    );
    let ask = json!({ "identity_kind": "email", "identity": "same@example.test" }).to_string();
    let link =
        send(&service, call(Method::POST, "/accounts/users/service/recoveries", &[], ask)).await;
    assert_eq!(link.status, StatusCode::NOT_FOUND, "no link for a suspended account");
    // The admin namespace's principal with the same address is another org's.
    let admin = json!({
        "identity_kind": "email", "identity": "same@example.test", "password": "seeded-password",
    });
    let admin = request(Method::POST, "/accounts/admin/auth/login", &[], admin.to_string());
    assert_eq!(status_of(&public, admin).await, StatusCode::OK);
    assert_eq!(
        control(&service, "suspensions", &user).await,
        (StatusCode::OK, json!({"state": "Suspended", "changed": false, "revoked_sessions": 0}))
    );

    assert_eq!(
        control(&service, "reinstatements", &user).await,
        (StatusCode::OK, json!({"state": "Active", "changed": true}))
    );
    assert_eq!(
        control(&service, "reinstatements", &user).await,
        (StatusCode::OK, json!({"state": "Active", "changed": false}))
    );
    assert_eq!(status_of(&public, me_with(&first)).await, StatusCode::UNAUTHORIZED);
    let fresh = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    me(&public, &fresh).await;
    let other = bearer(&send(&public, login("same@example.test", "seeded-password")).await);
    assert_eq!(
        control(&service, "revocations", &user).await,
        (StatusCode::OK, json!({"revoked_sessions": 2}))
    );
    for session in [&fresh, &other] {
        assert_eq!(status_of(&public, me_with(session)).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        status_of(&public, login("same@example.test", "seeded-password")).await,
        StatusCode::OK,
        "a revocation leaves the account active"
    );

    let stranger = json!(Uuid::max());
    for route in ["suspensions", "reinstatements", "revocations"] {
        assert_eq!(
            control(&service, route, &stranger).await,
            (StatusCode::NOT_FOUND, json!({"error": "not found"})),
            "{route}"
        );
    }
    sqlx::query("UPDATE accounts SET state = 'Disabled' WHERE org_id = $1")
        .bind(config.accounts.get("users").expect("users").org_id)
        .execute(&pool)
        .await
        .expect("disable");
    for route in ["suspensions", "reinstatements"] {
        assert_eq!(
            control(&service, route, &user).await,
            (StatusCode::CONFLICT, json!({"error": "account_disabled"})),
            "{route}"
        );
    }
    let (types, text) = feed_types(&service).await;
    for kind in ["AccountSuspend", "AccountReinstate"] {
        assert_eq!(types.iter().filter(|found| *found == kind).count(), 1, "{kind} in {types:?}");
    }
    assert!(text.contains(r#""reason":"suspension""#) && text.contains(r#""reason":"service""#));
    drop_schema(pool, &config).await;
}

/// Ruby bcrypt vectors, cost 04, for "legacy-pässword" and "replaced-pässword".
const LEGACY: &str = "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6";
const REPLACED: &str = "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxi";
const IMPORTS: &str = "/accounts/users/service/imports";

/// The users namespace, importing.
fn importing() -> Config {
    format!("{BASE}\n{}", ACCOUNTS.replace("register = true", "register = true\nimport = true"))
        .parse()
        .expect("importing namespace")
}

/// An active, verified import of `identity` with the legacy password.
fn import_of(external_id: &str, identity: &str) -> serde_json::Value {
    json!({
        "source": "legacy", "external_id": external_id, "identity_kind": "email",
        "identity": identity, "account_state": "Active", "grant_state": "Granted",
        "identity_state": "Verified", "credential_state": "Active", "mfa_required": false,
        "password_hash": LEGACY,
    })
}

fn replacing(external_id: &str, expected: &str, hash: &str) -> Request {
    let body = json!({
        "source": "legacy", "external_id": external_id,
        "expected_password_hash": expected, "password_hash": hash,
    });
    call(Method::POST, "/accounts/users/service/imports/password", &[], body.to_string())
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_imports_are_create_only_and_log_in_with_their_hash() {
    let mut config = importing();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let import = import_of("user-42", "Imported@Example.test");
    let created = send(&service, call(Method::POST, IMPORTS, &[], import.to_string())).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let receipt = body(&created);
    let replayed = send(&service, call(Method::POST, IMPORTS, &[], import.to_string())).await;
    assert_eq!((replayed.status, body(&replayed)), (StatusCode::OK, receipt.clone()));
    let mut fields: Vec<&str> =
        receipt.as_object().expect("object").keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, ["credential_id", "identity_id", "user_id"]);
    let logged_in = send(&public, login("imported@example.test", "legacy-pässword")).await;
    assert_eq!(logged_in.status, StatusCode::OK, "{}", logged_in.text());
    let edit = |key: &str, value: serde_json::Value| {
        let mut edited = import.clone();
        edited[key] = value;
        edited.to_string()
    };
    for (request_body, status, expected) in [
        (
            edit("identity", json!("changed@example.test")),
            StatusCode::CONFLICT,
            json!({"error": "binding_conflict"}),
        ),
        (
            edit("external_id", json!("user-43")),
            StatusCode::CONFLICT,
            json!({"error": "identity_taken"}),
        ),
        (
            edit("identity_state", json!("Unverified")),
            StatusCode::BAD_REQUEST,
            json!({"error": "unsupported import policy"}),
        ),
        (
            edit("org_id", json!(Uuid::max())),
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid import request"}),
        ),
    ] {
        let reply = send(&service, call(Method::POST, IMPORTS, &[], request_body.clone())).await;
        assert_eq!((reply.status, body(&reply)), (status, expected), "{request_body}");
    }
    let (types, text) = feed_types(&service).await;
    assert_eq!(types.iter().filter(|kind| *kind == "Provision").count(), 1, "{types:?}");
    assert!(!text.contains("$2a$") && !text.contains("argon2"), "{text}");
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_imported_passwords_are_replaced_only_while_the_importer_owns_them() {
    let mut config = importing();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    for (external_id, identity) in
        [("user-42", "upgraded@example.test"), ("user-44", "untouched@example.test")]
    {
        let import = import_of(external_id, identity).to_string();
        let created = send(&service, call(Method::POST, IMPORTS, &[], import)).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    }
    // A login upgrades the first one's hash: the kernel owns that password
    // now, and the importer's older hash may not overwrite it.
    let session = bearer(&send(&public, login("upgraded@example.test", "legacy-pässword")).await);
    let changed = send(&service, replacing("user-42", LEGACY, REPLACED)).await;
    assert_eq!(
        (changed.status, body(&changed)),
        (StatusCode::CONFLICT, json!({"error": "credential_changed"}))
    );
    me(&public, &session).await;

    // Nobody logged in to the second one: it is still the importer's.
    let replaced = send(&service, replacing("user-44", LEGACY, REPLACED)).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.text());
    let replaced = body(&replaced);
    assert_eq!(replaced["status"], "replaced");
    assert!(replaced["revoked_credential_id"].is_string());
    let retried = body(&send(&service, replacing("user-44", LEGACY, REPLACED)).await);
    assert_eq!(
        (retried["status"].clone(), retried["revoked_credential_id"].clone()),
        (json!("unchanged"), json!(null))
    );
    assert_eq!(retried["credential_id"], replaced["credential_id"]);
    assert_eq!(
        status_of(&public, login("untouched@example.test", "replaced-pässword")).await,
        StatusCode::OK
    );
    let missing = send(&service, replacing("user-99", LEGACY, REPLACED)).await;
    assert_eq!(
        (missing.status, body(&missing)),
        (StatusCode::NOT_FOUND, json!({"error": "not found"}))
    );
    let (types, text) = feed_types(&service).await;
    assert_eq!(types.iter().filter(|kind| *kind == "PasswordReplace").count(), 1, "{types:?}");
    assert!(!text.contains("$2a$") && !text.contains("argon2"), "{text}");
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_usernames_register_only_where_the_namespace_lists_the_kind() {
    let named = |external_id: &str, identity: &str| {
        json!({
            "external_id": external_id, "identity_kind": "username",
            "identity": identity, "password": "correct horse battery",
        })
        .to_string()
    };
    let registrations = "/accounts/users/service/registrations";
    let invalid = json!({ "error": "invalid registration request" });

    // The default namespace registers addresses only.
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { service, .. } = apps(&pool, &config);
    let refused =
        send(&service, call(Method::POST, registrations, &[], named("app-1", "mac-mini"))).await;
    assert_eq!((refused.status, body(&refused)), (StatusCode::BAD_REQUEST, invalid.clone()));
    drop_schema(pool, &config).await;

    // A namespace listing only `username` takes names and refuses addresses.
    let accounts =
        ACCOUNTS.replace("register = true", "register = true\nregister_kinds = [\"username\"]");
    let mut config: Config = format!("{BASE}\n{accounts}").parse().expect("username namespace");
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let created =
        send(&service, call(Method::POST, registrations, &[], named("app-1", "mac-mini"))).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(body(&created)["identity_state"], "Verified");
    let replayed =
        send(&service, call(Method::POST, registrations, &[], named("app-1", "mac-mini"))).await;
    assert_eq!((replayed.status, body(&replayed)), (StatusCode::OK, body(&created)));
    for (payload, status) in [
        (named("app-2", "mac-mini"), StatusCode::CONFLICT),
        (named("app-3", "Mac-Mini"), StatusCode::BAD_REQUEST),
        (named("app-7", " padded-name "), StatusCode::BAD_REQUEST),
        (named("app-4", "ab"), StatusCode::BAD_REQUEST),
        (registration("app-5", "new@example.test", "correct horse battery"), StatusCode::BAD_REQUEST),
        (
            json!({ "external_id": "app-6", "identity_kind": "username", "identity": "no-password" })
                .to_string(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let reply = send(&service, call(Method::POST, registrations, &[], payload.clone())).await;
        assert_eq!(reply.status, status, "{payload}: {}", reply.text());
    }
    // It logs in on the public listener at once, verified, with no grace configured.
    let login = json!({ "identity_kind": "username", "identity": "mac-mini", "password": "correct horse battery" });
    let session =
        send(&public, request(Method::POST, "/accounts/users/auth/login", &[], login.to_string()))
            .await;
    assert_eq!(session.status, StatusCode::OK, "{}", session.text());
    assert_eq!(me(&public, &bearer(&session)).await["identity_verified"], true);
    // No link reaches a username, and its registration is not withdrawn.
    let cancel = send(
        &service,
        call(
            Method::POST,
            "/accounts/users/service/registrations/cancel",
            &[],
            json!({ "external_id": "app-1" }).to_string(),
        ),
    )
    .await;
    assert_eq!(cancel.status, StatusCode::CONFLICT, "{}", cancel.text());
    let recovery = send(
        &service,
        call(
            Method::POST,
            "/accounts/users/service/recoveries",
            &[],
            json!({ "identity_kind": "username", "identity": "mac-mini" }).to_string(),
        ),
    )
    .await;
    assert_eq!(recovery.status, StatusCode::BAD_REQUEST, "{}", recovery.text());
    drop_schema(pool, &config).await;
}

fn login_on(device: &serde_json::Value) -> Request {
    let body = json!({
        "identity_kind": "email", "identity": "same@example.test",
        "password": "seeded-password", "device": device,
    });
    request(Method::POST, "/accounts/users/auth/login", &[], body.to_string())
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_devices_are_declared_at_login_listed_labelled_and_revoked() {
    let mut config = config();
    let pool = prepared(&mut config).await;
    let Apps { public, service } = apps(&pool, &config);
    let plain = send(&public, login("same@example.test", "seeded-password")).await;
    assert!(body(&plain).get("device_id").is_none(), "no device declared, nothing said");
    let undeclared = me(&public, &bearer(&plain)).await;
    assert!(undeclared.get("device_id").is_none(), "released clients read exact key sets");

    let phone = json!({"id": "phone-1", "label": "Pixel 9", "kind": "native"});
    let laptop = json!({"id": "laptop-1", "label": "Work laptop", "kind": "browser"});
    let on_phone = send(&public, login_on(&phone)).await;
    assert_eq!(on_phone.status, StatusCode::OK, "{}", on_phone.text());
    let phone_id = body(&on_phone)["device_id"].clone();
    assert!(phone_id.is_string(), "{phone_id}");
    let phone_session = bearer(&on_phone);
    let seen = me(&public, &phone_session).await;
    assert_eq!(seen["device_id"], phone_id);
    let user = seen["user_id"].clone();
    let laptop_session = bearer(&send(&public, login_on(&laptop)).await);
    for bad in [
        json!({"id": "", "label": "x", "kind": "native"}),
        json!({"id": "x", "label": "x", "kind": "toaster"}),
        json!({"id": "x", "label": "a\nb", "kind": "cli"}),
    ] {
        let refused = send(&public, login_on(&bad)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{bad}");
        assert!(refused.text().contains("invalid_device"), "{}", refused.text());
    }

    let devices_path =
        format!("/accounts/users/service/devices?user_id={}", user.as_str().expect("id"));
    let list = async || {
        let reply = send(&service, call(Method::GET, &devices_path, &[], "")).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        body(&reply)["devices"].as_array().expect("devices").clone()
    };
    let devices = list().await;
    assert_eq!(devices.len(), 2);
    let listed = devices.iter().find(|device| device["device_id"] == phone_id).expect("phone");
    assert_eq!(
        (&listed["external_id"], &listed["label"], &listed["kind"], &listed["sessions"]),
        (&json!("phone-1"), &json!("Pixel 9"), &json!("native"), &json!(1))
    );
    let keys = devices_path.replace("/devices?", "/passkeys?");
    let keys = send(&service, call(Method::GET, &keys, &[], "")).await;
    assert_eq!((keys.status, body(&keys)), (StatusCode::OK, json!({"passkeys": []})));
    let sessions =
        format!("/accounts/users/service/sessions?user_id={}", user.as_str().expect("id"));
    let sessions = body(&send(&service, call(Method::GET, &sessions, &[], "")).await);
    let linked = sessions["sessions"].as_array().expect("sessions");
    assert_eq!(linked.iter().filter(|session| session["device_id"] == phone_id).count(), 1);

    let post = |route: &'static str, payload: serde_json::Value| {
        let path = format!("/accounts/users/service/devices/{route}");
        call(Method::POST, &path, &[], payload.to_string())
    };
    let labelled = json!({"user_id": user, "device_id": phone_id, "label": "Old phone"});
    let reply = send(&service, post("labels", labelled.clone())).await;
    assert_eq!((reply.status, body(&reply)), (StatusCode::OK, json!({"changed": true})));
    let reply = send(&service, post("labels", labelled)).await;
    assert_eq!(body(&reply), json!({"changed": false}));
    let empty = json!({"user_id": user, "device_id": phone_id, "label": ""});
    assert_eq!(send(&service, post("labels", empty)).await.status, StatusCode::BAD_REQUEST);

    let target = json!({"user_id": user, "device_id": phone_id});
    let reply = send(&service, post("revocations", target.clone())).await;
    assert_eq!(
        (reply.status, body(&reply)),
        (StatusCode::OK, json!({"revoked": true, "revoked_sessions": 1, "revoked_grants": 0}))
    );
    assert_eq!(status_of(&public, me_with(&phone_session)).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status_of(&public, me_with(&laptop_session)).await, StatusCode::OK);
    let reply = send(&service, post("revocations", target)).await;
    assert_eq!(body(&reply), json!({"revoked": false, "revoked_sessions": 0, "revoked_grants": 0}));
    let stranger = json!({"user_id": Uuid::max(), "device_id": phone_id});
    assert_eq!(send(&service, post("revocations", stranger)).await.status, StatusCode::NOT_FOUND);

    let back = send(&public, login_on(&phone)).await;
    assert_eq!(back.status, StatusCode::OK, "a revoked device does not block the sign-in");
    assert_eq!(body(&back)["device_id"], json!(null), "but the session is not linked to it");
    assert_eq!(list().await.len(), 1);
    drop_schema(pool, &config).await;
}
