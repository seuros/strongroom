use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::AssertSqlSafe;
use strongroom_core::config::DatabaseConfig;
use strongroom_core::db::{migrations, pool};
use strongroom_http::Shutdown;

async fn database(label: &str) -> (PgPool, SchemaName) {
    let url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("disposable database URL");
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_nanos();
    let schema = SchemaName::new(format!("strongroom_sweeper_{label}_{nonce}")).expect("schema");
    let pool = pool::connect(&DatabaseConfig::new(url, schema.clone(), 4)).await.expect("connect");
    migrations::run(&pool, &schema).await.expect("migrate");
    (pool, schema)
}

/// `count` audit events far beyond every retention window.
async fn old_events(pool: &PgPool, count: i64) {
    sqlx::query(
        "INSERT INTO events (actor_type, subject_type, event_type, at)
         SELECT 'system', 'session', 'Revoke', clock_timestamp() - interval '400 days'
         FROM generate_series(1, $1)",
    )
    .bind(count)
    .execute(pool)
    .await
    .expect("old events");
}

/// A sweep, once the lock another sweep just dropped is free again.
async fn sweep_when_free(
    pool: &PgPool,
    schema: &SchemaName,
    guard: &WeakShutdownGuard,
) -> PruneReport {
    for _ in 0..250 {
        if let Some(swept) = sweep(
            pool,
            schema,
            RetentionConfig::default(),
            &DelegationRetention::default(),
            2,
            guard,
        )
        .await
        .expect("sweep")
        {
            return swept;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the prune lock was never released");
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_sweep_drains_its_backlog_alone_and_stops_between_rounds_on_shutdown() {
    let (pool, schema) = database("drain").await;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let shutdown = Shutdown::new(async {
        // A dropped sender is a shutdown too.
        stopped.await.ok();
    });
    let guard = shutdown.guard_weak();
    old_events(&pool, 5).await;

    // Another daemon is sweeping: this one skips the interval.
    let held = PruneLock::try_acquire(&pool, &schema).await.expect("lock").expect("free");
    let skipped = sweep(
        &pool,
        &schema,
        RetentionConfig::default(),
        &DelegationRetention::default(),
        2,
        &guard,
    )
    .await;
    assert_eq!(skipped.expect("sweep"), None);
    drop(held);
    // Rounds of two until one comes in short: the whole backlog.
    assert_eq!(sweep_when_free(&pool, &schema, &guard).await.events, 5);

    old_events(&pool, 5).await;
    stop.send(()).expect("signal shutdown");
    guard.shutdown_signal_triggered().await;
    let swept = sweep_when_free(&pool, &schema, &guard).await;
    assert_eq!(swept.events, 2, "the round under way finishes, the next never starts");
    sqlx::raw_sql(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(&pool)
        .await
        .expect("drop schema");
    pool.close().await;
}
