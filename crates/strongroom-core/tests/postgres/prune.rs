use super::*;
use strongroom_core::config::RetentionConfig;
use strongroom_core::db::prune::{DelegationRetention, PruneReport};

async fn prune(
    pool: &PgPool,
    retention: RetentionConfig,
    limit: u32,
) -> Result<PruneReport, sqlx::Error> {
    strongroom_core::db::prune::prune(pool, retention, &DelegationRetention::default(), limit).await
}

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
    assert_eq!(
        swept,
        PruneReport { expired: 1, sessions: 0, tokens: 0, events: 0, ..PruneReport::default() }
    );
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
    assert_eq!(
        swept,
        PruneReport { expired: 0, sessions: 2, tokens: 0, events: 2, ..PruneReport::default() }
    );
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

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn one_sweeper_holds_the_prune_lock_and_dropping_it_frees_the_lock() {
    use strongroom_core::db::prune::PruneLock;

    let (pool, schema) = seeded_database("prunelock").await;
    retired(&pool, 3, 400).await;
    let retention = RetentionConfig::default();
    let mut first = PruneLock::try_acquire(&pool, &schema).await.expect("lock").expect("free");
    assert!(
        PruneLock::try_acquire(&pool, &schema).await.expect("second try").is_none(),
        "one sweeper at a time"
    );
    let mut total =
        first.prune(retention, &DelegationRetention::default(), 2).await.expect("first round");
    assert_eq!(
        total,
        PruneReport { expired: 0, sessions: 2, tokens: 0, events: 2, ..PruneReport::default() }
    );
    assert!(!total.drained(2), "a full batch may leave more behind");
    let round =
        first.prune(retention, &DelegationRetention::default(), 2).await.expect("second round");
    assert!(round.drained(2) && !round.is_empty());
    total += round;
    assert_eq!(
        total,
        PruneReport { expired: 0, sessions: 3, tokens: 0, events: 3, ..PruneReport::default() }
    );
    assert!(
        first
            .prune(retention, &DelegationRetention::default(), 2)
            .await
            .expect("idle round")
            .is_empty()
    );
    // Another schema's sweeper is not this one's.
    let (other_pool, other_schema) = seeded_database("prunelockother").await;
    let other = PruneLock::try_acquire(&other_pool, &other_schema).await.expect("lock");
    assert!(other.is_some(), "the lock is per schema");
    drop(other);
    cleanup(&other_pool, &other_schema).await;
    // Dropping the lock closes its connection, which releases the lock.
    drop(first);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if PruneLock::try_acquire(&pool, &schema).await.expect("retry").is_some() {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "the dropped lock was never released");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(counts(&pool).await, (0, 0));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn pruning_forgets_mfa_lockouts_only_after_a_day_idle() {
    let (pool, schema) = seeded_database("prune_mfa").await;
    let users: Vec<Uuid> =
        sqlx::query_scalar("INSERT INTO users SELECT FROM generate_series(1, 2) RETURNING id")
            .fetch_all(&pool)
            .await
            .expect("users");
    // Idle 25 h past its window, idle 23 h (strikes not yet forgiven), and a
    // lock still running.
    sqlx::query(
        "INSERT INTO mfa_login_locks (user_id, failures, expires_at, strikes) VALUES
             ($1, 3, clock_timestamp() - interval '25 hours', 2),
             ($2, 10, clock_timestamp() - interval '23 hours', 1),
             ($3, 10, clock_timestamp() + interval '1 hour', 1)",
    )
    .bind(USER)
    .bind(users[0])
    .bind(users[1])
    .execute(&pool)
    .await
    .expect("lockouts");
    let swept = prune(&pool, RetentionConfig::default(), 100).await.expect("prune");
    assert_eq!(swept.mfa_locks, 1);
    let left: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM mfa_login_locks ORDER BY expires_at")
            .fetch_all(&pool)
            .await
            .expect("remaining");
    assert_eq!(left, users);
    cleanup(&pool, &schema).await;
}
