use super::*;

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn concurrent_bootstrap_is_serialized() {
    let (pool, schema) = database("startup").await;
    let (left, right) =
        tokio::join!(migrations::run(&pool, &schema), migrations::run(&pool, &schema));
    let outcomes = [left.expect("first startup"), right.expect("second startup")];
    assert_eq!(outcomes.iter().filter(|&&o| o == MigrationOutcome::Applied).count(), 1);
    assert_eq!(outcomes.iter().filter(|&&o| o == MigrationOutcome::AlreadyPresent).count(), 1);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn unrelated_schema_is_not_adopted() {
    let (pool, schema) = database("unrelated").await;
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
        .execute(&pool)
        .await
        .expect("unrelated schema");
    assert_matches!(migrations::run(&pool, &schema).await, Err(sqlx::Error::Protocol(_)));
    let ledger: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
        .bind(format!("{schema}._strongroom_migrations"))
        .fetch_one(&pool)
        .await
        .expect("ledger check");
    assert_eq!(ledger, None, "failure must roll back ledger creation");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn newer_schema_version_is_rejected() {
    let (pool, schema) = database("future").await;
    migrations::run(&pool, &schema).await.expect("bootstrap");
    sqlx::query("INSERT INTO _strongroom_migrations (version) VALUES ($1)")
        .bind(migrations::LATEST_VERSION + 1)
        .execute(&pool)
        .await
        .expect("future version");
    assert_matches!(migrations::run(&pool, &schema).await, Err(sqlx::Error::Protocol(_)));
    cleanup(&pool, &schema).await;
}
