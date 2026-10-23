use super::*;
use crate::service;
use crate::test_support::{closed_pool, request, send};
use rama::http::Method;

fn schema(name: &str) -> SchemaName {
    SchemaName::new(name).expect("schema")
}

#[tokio::test]
async fn liveness_needs_nothing_and_readiness_needs_the_database() {
    let app = service(router(AdminState::new(closed_pool(), schema("strongroom"), Arc::default())));
    let cases = [
        (Method::GET, "/admin/live", StatusCode::OK, r#"{"status":"live"}"#),
        (
            Method::GET,
            "/admin/ready",
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"reason":"database","status":"unavailable"}"#,
        ),
        (
            Method::GET,
            "/admin/health",
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"reason":"database","status":"unavailable"}"#,
        ),
        (Method::POST, "/admin/ready", StatusCode::METHOD_NOT_ALLOWED, ""),
        (Method::GET, "/admin/missing", StatusCode::NOT_FOUND, ""),
    ];
    for (method, uri, status, body) in cases {
        let reply = send(&app, request(method.clone(), uri, &[], ())).await;
        assert_eq!(reply.status, status, "{method} {uri}");
        assert_eq!(reply.text(), body, "{method} {uri}");
    }
}

#[tokio::test]
async fn metrics_expose_the_shared_counters() {
    let metrics = Arc::new(crate::metrics::Metrics::default());
    metrics.login(crate::metrics::LoginOutcome::ThrottledClient);
    let app =
        service(router(AdminState::new(closed_pool(), schema("strongroom"), Arc::clone(&metrics))));
    let reply = send(&app, request(Method::GET, "/admin/metrics", &[], ())).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.headers[header::CONTENT_TYPE], "text/plain; version=0.0.4; charset=utf-8");
    assert_eq!(reply.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(reply.text().contains("strongroom_login_total{outcome=\"throttled_client\"} 1"));
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn readiness_requires_the_served_schema_version() {
    let nonce = jiff::Timestamp::now().as_nanosecond();
    let schema = schema(&format!("strongroom_admin_{nonce}"));
    let config = strongroom_core::config::DatabaseConfig::new(
        std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable database URL"),
        schema.clone(),
        2,
    );
    let pool = strongroom_core::db::pool::connect(&config).await.expect("connect");
    let app = service(router(AdminState::new(pool.clone(), schema.clone(), Arc::default())));
    let missing = send(&app, request(Method::GET, "/admin/ready", &[], ())).await;
    strongroom_core::db::migrations::run(&pool, &schema).await.expect("migrate");
    let ready = send(&app, request(Method::GET, "/admin/ready", &[], ())).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .expect("drop schema");
    pool.close().await;

    assert_eq!(missing.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        missing.text(),
        format!(
            r#"{{"expected":{LATEST_VERSION},"reason":"schema","schema_version":null,"status":"unavailable"}}"#
        )
    );
    assert_eq!(ready.status, StatusCode::OK);
    assert_eq!(ready.text(), format!(r#"{{"schema_version":{LATEST_VERSION},"status":"ready"}}"#));
    assert_eq!(ready.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(ready.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
}
