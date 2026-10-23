use super::*;

async fn version_two(label: &str) -> (PgPool, SchemaName) {
    let (pool, schema) = database(label).await;
    let upgrade = include_str!("../../migrations/002_session_access.sql")
        .replace("{{schema}}", schema.as_str());
    sqlx::raw_sql(AssertSqlSafe(format!(
        "{}\n{upgrade}
         CREATE TABLE {schema}._strongroom_migrations (
             version bigint PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()
         );
         INSERT INTO {schema}._strongroom_migrations (version) VALUES (1), (2)",
        migrations::render_schema(&schema),
    )))
    .execute(&pool)
    .await
    .expect("version 2 deployment");
    seed(&pool).await;
    (pool, schema)
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn credential_upgrade_preserves_existing_hashes() {
    let (pool, schema) = version_two("v2password").await;
    let before: String = sqlx::query_scalar("SELECT secret_hash FROM credentials")
        .fetch_one(&pool)
        .await
        .expect("hash before migration");
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade"),
        MigrationOutcome::Upgraded { from: 2, to: 8 }
    );
    let after: String = sqlx::query_scalar("SELECT secret_hash FROM credentials")
        .fetch_one(&pool)
        .await
        .expect("hash after migration");
    assert_eq!(before, after);
    issue(&pool).await;
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn ambiguous_legacy_password_slots_abort_upgrade_without_selecting_a_winner() {
    for identity_bound in [false, true] {
        let (pool, schema) = version_two("duplicate").await;
        if !identity_bound {
            sqlx::query("UPDATE credentials SET identity_id = NULL")
                .execute(&pool)
                .await
                .expect("account-wide slot");
        }
        sqlx::query(
            "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
             SELECT user_id, identity_id, kind, state, secret_hash FROM credentials",
        )
        .execute(&pool)
        .await
        .expect("legacy ambiguity");
        assert!(migrations::run(&pool, &schema).await.is_err());
        let versions: Vec<i64> =
            sqlx::query_scalar("SELECT version FROM _strongroom_migrations ORDER BY version")
                .fetch_all(&pool)
                .await
                .expect("history");
        assert_eq!(versions, [1, 2]);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM credentials")
            .fetch_one(&pool)
            .await
            .expect("credentials preserved");
        assert_eq!(count, 2);
        cleanup(&pool, &schema).await;
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn foreign_identity_binding_aborts_upgrade() {
    let (pool, schema) = version_two("foreignid").await;
    let other: Uuid = sqlx::query_scalar("INSERT INTO users DEFAULT VALUES RETURNING id")
        .fetch_one(&pool)
        .await
        .expect("other user");
    sqlx::query("UPDATE credentials SET user_id = $1")
        .bind(other)
        .execute(&pool)
        .await
        .expect("legacy foreign binding");
    assert!(migrations::run(&pool, &schema).await.is_err());
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _strongroom_migrations")
        .fetch_one(&pool)
        .await
        .expect("version");
    assert_eq!(version, 2);
    cleanup(&pool, &schema).await;
}
