use super::*;
use strongroom_core::config::RetentionConfig;
use strongroom_core::db::prune::{PruneReport, prune};

/// Inserts `count` revoked sessions and events, aged `days` old.
async fn retired(pool: &PgPool, count: i64, days: i64) {
    sqlx::query(
        "INSERT INTO sessions
             (user_id, org_id, app_id, state, token_digest, issued_at, expires_at, updated_at)
         SELECT $1, $2, $3, 'Revoked', sha256(n::text::bytea),
                clock_timestamp() - make_interval(days => $4::int),
                clock_timestamp() - make_interval(days => $4::int),
                clock_timestamp() - make_interval(days => $4::int)
         FROM generate_series(1, $5) AS n",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .bind(i32::try_from(days).expect("days"))
    .bind(count)
    .execute(pool)
    .await
    .expect("retired sessions");
    sqlx::query(
        "INSERT INTO events (org_id, app_id, actor_type, subject_type, event_type, at)
         SELECT $1, $2, 'system', 'session', 'Revoke',
                clock_timestamp() - make_interval(days => $3::int)
         FROM generate_series(1, $4) AS n",
    )
    .bind(ORG)
    .bind(APP)
    .bind(i32::try_from(days).expect("days"))
    .bind(count)
    .execute(pool)
    .await
    .expect("old events");
}

async fn counts(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
        .fetch_one(pool)
        .await
        .expect("counts")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn pruning_expires_live_rows_then_deletes_terminal_ones_within_its_limit() {
    let (pool, schema) = seeded_database("prune").await;
    let retention = RetentionConfig::default();
    let session = issue(&pool).await;

    // Nothing is due: a live session and a fresh event are not retention work.
    assert_eq!(prune(&pool, retention, 100).await.expect("idle sweep"), PruneReport::default());
    load_session(&pool, &session.token).await.expect("pruning keeps live sessions");

    // `Expired` used to be a state the kernel never wrote: an expired session
    // stayed `Issued` forever even though it authenticated nothing.
    sqlx::query("UPDATE sessions SET expires_at = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .expect("expire the session");
    let swept = prune(&pool, retention, 100).await.expect("expiry sweep");
    assert_eq!(swept, PruneReport { expired: 1, sessions: 0, tokens: 0, events: 0 });
    let state: String = sqlx::query_scalar("SELECT state FROM sessions WHERE id = $1")
        .bind(session.session_id)
        .fetch_one(&pool)
        .await
        .expect("state");
    assert_eq!(state, "Expired");
    assert_matches!(
        load_session(&pool, &session.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    // Expiry is a clock fact, not an action: it writes no audit event.
    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events").fetch_one(&pool).await.expect("events");
    assert_eq!(events, 1, "only the login's own Issue event");

    // Inside the retention window nothing is deleted, however often it runs.
    for _ in 0..2 {
        let swept = prune(&pool, retention, 100).await.expect("retained sweep");
        assert_eq!(swept, PruneReport::default());
    }
    assert_eq!(counts(&pool).await, (1, 1));

    // Beyond it, each sweep deletes at most `limit` rows per class, so one
    // invocation can never turn into an unbounded delete.
    retired(&pool, 5, i64::from(retention.events_days.get()) + 1).await;
    assert_eq!(counts(&pool).await, (6, 6));
    let swept = prune(&pool, retention, 2).await.expect("bounded sweep");
    assert_eq!(swept, PruneReport { expired: 0, sessions: 2, tokens: 0, events: 2 });
    assert_eq!(counts(&pool).await, (4, 4));
    let mut sweeps = 1;
    while prune(&pool, retention, 2).await.expect("repeat sweep") != PruneReport::default() {
        sweeps += 1;
        assert!(sweeps < 10, "a bounded sweep must make progress");
    }
    // The live session's own Issue event and its (still retained) row remain.
    assert_eq!(counts(&pool).await, (1, 1));
    cleanup(&pool, &schema).await;
}
