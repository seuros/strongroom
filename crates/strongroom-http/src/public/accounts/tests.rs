use super::super::*;
use crate::service;
use crate::test_support::{Headers, Reply, closed_pool, request, send};
use sqlx::PgPool;
use throttle_machines::{GcraParams, KeyedGcra};

const BASE: &str = include_str!("../../../tests/fixtures/config.toml");
const ACCOUNTS: &str = include_str!("../../../tests/fixtures/accounts.toml");
const SEED: &str = include_str!("../../../tests/fixtures/account_principals.sql");

fn config() -> Config {
    format!("{BASE}\n{ACCOUNTS}").parse().expect("namespace config")
}

fn state() -> PublicState {
    PublicState::new(closed_pool(), &config()).expect("state")
}

fn payload(password: &str) -> String {
    serde_json::json!({
        "identity_kind": "email", "identity": "same@example.test", "password": password
    })
    .to_string()
}

fn pair(reply: &Reply) -> String {
    let header = &reply.headers[header::SET_COOKIE];
    assert!(header.is_sensitive());
    header.to_str().expect("cookie").split(';').next().expect("pair").to_owned()
}

fn token(cookie: &str) -> strongroom_core::auth::session::SessionToken {
    cookie.split_once('=').expect("pair").1.parse().expect("token")
}

#[tokio::test]
async fn fixed_namespace_routes_disable_unscoped_aliases_and_registration() {
    let app = service(router(state()));
    for (method, path) in [
        (Method::POST, "/auth/login"),
        (Method::DELETE, "/auth/logout"),
        (Method::POST, "/auth/rotate"),
        (Method::GET, "/me"),
        (Method::GET, "/accounts/unknown/me"),
        (Method::POST, "/accounts/users/auth/register"),
        (Method::POST, "/accounts/admin/auth/register"),
    ] {
        let reply = send(&app, request(method, path, &[], "")).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
    }
    for name in ["users", "admin"] {
        let path = format!("/accounts/{name}/auth/login");
        let bad_json = send(&app, request(Method::POST, &path, &[], "{")).await;
        assert_eq!(bad_json.status, StatusCode::BAD_REQUEST);
        let mut missing_marker = request(Method::POST, &path, &[], "{");
        missing_marker.headers_mut().remove("x-strongroom-request");
        assert_eq!(send(&app, missing_marker).await.status, StatusCode::FORBIDDEN);
        let denied = send(
            &app,
            request(Method::POST, &path, &[("origin", "https://evil.example.test")], "{"),
        )
        .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);
        let mut override_scope: serde_json::Value =
            serde_json::from_str(&payload("x")).expect("body");
        override_scope["org_id"] = Uuid::nil().to_string().into();
        let denied =
            send(&app, request(Method::POST, &path, &[], override_scope.to_string())).await;
        assert_eq!(denied.status, StatusCode::BAD_REQUEST, "selectors are not namespace authority");
    }
}

#[tokio::test]
async fn every_path_spelling_the_router_accepts_keeps_its_route_binding() {
    let named = service(router(state()));
    let unscoped = PublicState::new(closed_pool(), &BASE.parse().expect("unscoped config"));
    let unscoped = service(router(unscoped.expect("state")));
    let preflight =
        [("origin", "https://app.example.test"), ("access-control-request-method", "GET")];
    let cases: [(_, Method, &str, Headers<'_>, StatusCode); 9] = [
        (&named, Method::POST, "/accounts/%75sers/auth/login", &[], StatusCode::BAD_REQUEST),
        (&named, Method::POST, "/Accounts/USERS/Auth/Login", &[], StatusCode::BAD_REQUEST),
        (&named, Method::GET, "/accounts/users/ME", &[], StatusCode::UNAUTHORIZED),
        (&named, Method::OPTIONS, "/accounts/admin/ME", &preflight, StatusCode::NO_CONTENT),
        (&named, Method::HEAD, "/accounts/users/me", &[], StatusCode::METHOD_NOT_ALLOWED),
        (&unscoped, Method::GET, "/ME", &[], StatusCode::UNAUTHORIZED),
        (&unscoped, Method::GET, "/%6De", &[], StatusCode::UNAUTHORIZED),
        (&unscoped, Method::POST, "/AUTH/LOGIN", &[], StatusCode::BAD_REQUEST),
        (&unscoped, Method::HEAD, "/me", &[], StatusCode::METHOD_NOT_ALLOWED),
    ];
    for (app, method, path, headers, status) in cases {
        let reply = send(app, request(method.clone(), path, headers, "{")).await;
        assert_eq!(reply.status, status, "{method} {path}: {}", reply.text());
    }
}

#[tokio::test]
async fn namespace_preflight_uses_fixed_methods_and_exact_trusted_origins() {
    let app = service(router(state()));
    for name in ["users", "admin"] {
        for (suffix, method) in [
            ("auth/login", "POST"),
            ("auth/logout", "DELETE"),
            ("auth/rotate", "POST"),
            ("me", "GET"),
        ] {
            let reply = send(
                &app,
                request(
                    Method::OPTIONS,
                    &format!("/accounts/{name}/{suffix}"),
                    &[
                        ("origin", "https://app.example.test"),
                        ("access-control-request-method", method),
                        ("access-control-request-headers", "x-strongroom-request, content-type"),
                    ],
                    "",
                ),
            )
            .await;
            assert_eq!(reply.status, StatusCode::NO_CONTENT);
            assert_eq!(reply.headers[header::ACCESS_CONTROL_ALLOW_METHODS], method);
            assert_eq!(
                reply.headers[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                "https://app.example.test"
            );
            assert!(!reply.headers.contains_key(header::SET_COOKIE));
        }
    }
}

#[tokio::test]
async fn namespace_routes_share_the_same_global_admission_budget() {
    let mut state = state();
    state.login.global = KeyedGcra::new(GcraParams::from_rate(1.0 / 3600.0, 1));
    let app = service(router(state));
    let first = send(&app, request(Method::POST, "/accounts/users/auth/login", &[], "{")).await;
    assert_eq!(first.status, StatusCode::BAD_REQUEST);
    let second = send(&app, request(Method::POST, "/accounts/admin/auth/login", &[], "{")).await;
    assert_eq!(second.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn namespace_routes_share_reader_and_worker_slots() {
    let state = Arc::new(state());
    let app = service(shared_router(&state));
    let readers = u32::try_from(state.login.readers.available_permits()).expect("bounded");
    let held = state.login.readers.try_acquire_many(readers).expect("occupy all readers");
    for namespace in ["users", "admin"] {
        let path = format!("/accounts/{namespace}/auth/login");
        let reply = send(&app, request(Method::POST, &path, &[], "{")).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "one shared reader cap");
    }
    drop(held);
    let workers = u32::try_from(state.login.workers.available_permits()).expect("bounded");
    let _held = state.login.workers.try_acquire_many(workers).expect("occupy all workers");
    for namespace in ["users", "admin"] {
        let path = format!("/accounts/{namespace}/auth/login");
        let reply = send(&app, request(Method::POST, &path, &[], payload("x"))).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "one shared worker cap");
    }
}

async fn snapshot(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
        .fetch_one(pool)
        .await
        .expect("snapshot")
}

async fn exercise(pool: &PgPool, config: &Config) {
    let app = service(router(PublicState::new(pool.clone(), config).expect("state")));
    let mut credentials = Vec::new();
    for (name, password) in [("users", "user-password"), ("admin", "admin-password")] {
        let login = send(
            &app,
            request(Method::POST, &format!("/accounts/{name}/auth/login"), &[], payload(password)),
        )
        .await;
        assert_eq!(login.status, StatusCode::OK);
        assert!(!login.text().contains("sr1_"));
        let cookie = pair(&login);
        assert!(cookie.starts_with(&format!("strongroom_session_{name}=")));
        let session = load_session(pool, &token(&cookie)).await.expect("issued");
        assert_eq!(
            (session.org_id, session.app_id),
            (
                config.accounts.get(name).expect("namespace").org_id,
                config.accounts.get(name).expect("namespace").app_id
            )
        );
        credentials.push((name, cookie, session.user_id));
    }
    assert_ne!(credentials[0].2, credentials[1].2, "same email must not join principals");
    let before = snapshot(pool).await;
    let cookies = format!("{}; {}", credentials[0].1, credentials[1].1);
    for (index, (name, cookie, _)) in credentials.iter().enumerate() {
        let other = &credentials[1 - index].1;
        let own = send(
            &app,
            request(Method::GET, &format!("/accounts/{name}/me"), &[("cookie", &cookies)], ""),
        )
        .await;
        assert_eq!(own.status, StatusCode::OK, "select only this namespace's cookie");
        assert!(!own.headers.contains_key(header::SET_COOKIE));
        let foreign_bearer = format!("Bearer {}", token(other).expose().as_str());
        let renamed = format!("strongroom_session_{name}={}", token(other).expose().as_str());
        let denied = send(
            &app,
            request(Method::GET, &format!("/accounts/{name}/me"), &[("cookie", &renamed)], ""),
        )
        .await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED, "cookie names are not the boundary");
        for (method, suffix, expected) in [
            (Method::GET, "me", StatusCode::UNAUTHORIZED),
            (Method::POST, "auth/rotate", StatusCode::UNAUTHORIZED),
            (Method::DELETE, "auth/logout", StatusCode::NO_CONTENT),
        ] {
            let reply = send(
                &app,
                request(
                    method,
                    &format!("/accounts/{name}/{suffix}"),
                    &[("cookie", cookie), ("authorization", &foreign_bearer)],
                    "",
                ),
            )
            .await;
            assert_eq!(reply.status, expected);
        }
        assert_eq!(snapshot(pool).await, before, "foreign requests must not commit mutations");
        load_session(pool, &token(cookie)).await.expect("own session preserved");
        load_session(pool, &token(other)).await.expect("foreign session preserved");
        let wrong_password = if *name == "users" { "admin-password" } else { "user-password" };
        let denied = send(
            &app,
            request(
                Method::POST,
                &format!("/accounts/{name}/auth/login"),
                &[],
                payload(wrong_password),
            ),
        )
        .await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    }
    for (name, cookie, _) in &credentials {
        own_lifecycle(&app, pool, name, cookie).await;
    }
    let untouched: bool = sqlx::query_scalar("SELECT to_regclass('admin_users') IS NULL")
        .fetch_one(pool)
        .await
        .expect("adapter metadata never creates/queries an admin table");
    assert!(untouched);
}

async fn own_lifecycle(
    app: &impl rama::Service<Request, Output = Response, Error = std::convert::Infallible>,
    pool: &PgPool,
    name: &str,
    cookie: &str,
) {
    let rotated = send(
        app,
        request(Method::POST, &format!("/accounts/{name}/auth/rotate"), &[("cookie", cookie)], ""),
    )
    .await;
    assert_eq!(rotated.status, StatusCode::OK);
    let replacement = pair(&rotated);
    assert!(replacement.starts_with(&format!("strongroom_session_{name}=")));
    assert!(load_session(pool, &token(cookie)).await.is_err());
    let logout = send(
        app,
        request(
            Method::DELETE,
            &format!("/accounts/{name}/auth/logout"),
            &[("cookie", &replacement)],
            "",
        ),
    )
    .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT);
    assert!(pair(&logout).ends_with('='));
    assert!(load_session(pool, &token(&replacement)).await.is_err());
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_namespaces_isolate_credentials_cookies_sessions_and_mutations() {
    let mut config = config();
    config.database.url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable URL");
    config.database.schema = strongroom_core::config::SchemaName::new(format!(
        "strongroom_ns_{}",
        Timestamp::now().as_nanosecond(),
    ))
    .expect("schema");
    let pool = strongroom_core::db::pool::connect(&config.database).await.expect("connect");
    strongroom_core::db::migrations::run(&pool, &config.database.schema).await.expect("migrate");
    let work_pool = pool.clone();
    let schema = config.database.schema.clone();
    let result = tokio::spawn(async move {
        let user_hash =
            strongroom_core::auth::password::hash_password("user-password").await.expect("hash");
        let admin_hash =
            strongroom_core::auth::password::hash_password("admin-password").await.expect("hash");
        let count: i64 = sqlx::query_scalar(SEED)
            .bind(user_hash)
            .bind(admin_hash)
            .fetch_one(&work_pool)
            .await
            .expect("synthetic independent principals");
        assert_eq!(count, 2);
        exercise(&work_pool, &config).await;
    })
    .await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .expect("drop namespace fixture");
    pool.close().await;
    result.expect("namespace regression");
}
