//! Registration, verification links, the grace policy and the feed through the
//! real routers against a disposable PostgreSQL 18 schema.

use super::*;
use serde_json::json;

use crate::public::{self, PublicState};
use crate::test_support::request;

const SEED: &str = include_str!("../../../tests/fixtures/account_principals.sql");

/// A disposable schema at the latest version, seeded with both namespaces.
async fn prepared(config: &mut Config) -> PgPool {
    config.database.url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable URL");
    config.database.schema = strongroom_core::config::SchemaName::new(format!(
        "strongroom_service_{}",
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

async fn drop_schema(pool: PgPool, config: &Config) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {} CASCADE", config.database.schema)))
        .execute(&pool)
        .await
        .expect("drop test schema");
    pool.close().await;
}

struct Apps<P, S> {
    public: P,
    service: S,
}

fn apps(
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

fn body(reply: &Reply) -> serde_json::Value {
    assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store", "{}", reply.text());
    serde_json::from_str(reply.text()).expect("JSON body")
}

fn login(identity: &str, password: &str) -> Request {
    let body = json!({ "identity_kind": "email", "identity": identity, "password": password });
    request(Method::POST, "/accounts/users/auth/login", &[], body.to_string())
}

/// `POST /accounts/users/verify` from the application's page, as its button sends it.
fn confirm(token: &str) -> Request {
    let body = json!({ "token": token }).to_string();
    request(Method::POST, "/accounts/users/verify", &[("origin", "https://app.example.test")], body)
}

fn bearer(reply: &Reply) -> String {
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
