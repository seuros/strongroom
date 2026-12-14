use super::*;

async fn prepared(label: &str) -> (PgPool, SchemaName, LoginResult) {
    let (pool, schema) = seeded_database(label).await;
    let session = issue(&pool).await;
    (pool, schema, session)
}

pub async fn denied(pool: &PgPool, token: &SessionToken) {
    assert_matches!(load_session(pool, token).await, Err(Error::Auth(AuthError::SessionNotFound)));
    assert_matches!(
        rotate_session(pool, token, sessions()).await.expect("rotation query"),
        Rotation::Denied
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn current_access_is_checked_for_existing_sessions() {
    let (pool, schema, session) = prepared("access").await;
    let cases = [
        ("UPDATE accounts SET state = 'Suspended'", "UPDATE accounts SET state = 'Active'"),
        ("UPDATE accounts SET state = 'Disabled'", "UPDATE accounts SET state = 'Active'"),
        ("UPDATE apps SET state = 'Disabled'", "UPDATE apps SET state = 'Active'"),
        ("UPDATE app_grants SET state = 'Revoked'", "UPDATE app_grants SET state = 'Granted'"),
        (
            "DELETE FROM app_grants",
            "INSERT INTO app_grants (user_id, app_id, state)
             SELECT user_id, app_id, 'Granted' FROM sessions LIMIT 1",
        ),
        (
            "DELETE FROM accounts",
            "INSERT INTO accounts (user_id, org_id, state)
             SELECT user_id, org_id, 'Active' FROM sessions LIMIT 1",
        ),
        // The credential and identity that authenticated the session are part
        // of its current access: revoking either ends it, without the writer
        // having to go through Strongroom to revoke the sessions themselves.
        ("UPDATE credentials SET state = 'Revoked'", "UPDATE credentials SET state = 'Active'"),
        ("UPDATE identities SET state = 'Disabled'", "UPDATE identities SET state = 'Verified'"),
    ];
    for (disable, restore) in cases {
        sqlx::query(disable).execute(&pool).await.expect("disable access");
        denied(&pool, &session.token).await;
        sqlx::query(restore).execute(&pool).await.expect("restore access");
        assert!(
            load_session(&pool, &session.token)
                .await
                .expect("restored")
                .is_valid_at(Timestamp::now())
        );
    }
    let rotations: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'Rotate'")
            .fetch_one(&pool)
            .await
            .expect("events");
    assert_eq!(rotations, 0, "denial must not mutate sessions or emit a rotation");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn app_and_session_must_belong_to_the_same_org() {
    let (pool, schema, session) = prepared("scope").await;
    let other: Uuid = sqlx::query_scalar("INSERT INTO orgs (name) VALUES ('Other') RETURNING id")
        .fetch_one(&pool)
        .await
        .expect("other org");
    sqlx::query("INSERT INTO accounts (user_id, org_id, state) VALUES ($1, $2, 'Active')")
        .bind(USER)
        .bind(other)
        .execute(&pool)
        .await
        .expect("other account");
    sqlx::query("UPDATE sessions SET org_id = $1 WHERE id = $2")
        .bind(other)
        .bind(session.session_id)
        .execute(&pool)
        .await
        .expect("mismatched session scope");
    denied(&pool, &session.token).await;
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn expired_sessions_cannot_rotate_even_in_an_older_transaction() {
    let (pool, schema, session) = prepared("expiry").await;
    let mut tx = pool.begin().await.expect("begin before expiry");
    sqlx::query("UPDATE sessions SET expires_at = clock_timestamp() + interval '50 milliseconds'")
        .execute(&mut *tx)
        .await
        .expect("short expiry");
    sqlx::query("SELECT pg_sleep(0.1)").execute(&mut *tx).await.expect("wait for expiry");
    let digest = session.token.digest();
    let successor = SessionToken::generate().expect("successor").digest();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM rotate_session($1, $2, 3600, 2592000, 0, 0)")
            .bind(&digest.as_bytes()[..])
            .bind(&successor.as_bytes()[..])
            .fetch_one(&mut *tx)
            .await
            .expect("rotate in old transaction");
    assert_eq!(count, 0, "transaction-start time must not revive an expired session");
    tx.commit().await.expect("commit");
    assert_matches!(
        rotate_session(&pool, &session.token, sessions()).await.expect("rotate expired"),
        Rotation::Denied
    );
    assert_matches!(
        load_session(&pool, &session.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("sessions");
    assert_eq!(issued, 1);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn concurrent_rotation_has_exactly_one_successor_and_then_detects_reuse() {
    let (pool, schema, session) = prepared("rotation").await;
    let (left, right) = tokio::join!(
        rotate_session(&pool, &session.token, sessions()),
        rotate_session(&pool, &session.token, sessions())
    );
    let results = [left.expect("first rotation"), right.expect("second rotation")];
    let successors: Vec<_> = results
        .iter()
        .filter_map(|outcome| match outcome {
            Rotation::Issued(issued) => Some(issued),
            _ => None,
        })
        .collect();
    assert_eq!(successors.len(), 1, "{results:?}");
    let rotations: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'Rotate'")
            .fetch_one(&pool)
            .await
            .expect("events");
    assert_eq!(rotations, 1);
    // The loser presented a token this schema had just retired, which is reuse:
    // the family ends, including the successor the winner issued. Racing
    // rotations are a caller error, not a benign retry.
    assert_matches!(
        load_session(&pool, &successors[0].token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE state <> 'Revoked'")
        .fetch_one(&pool)
        .await
        .expect("states");
    assert_eq!(live, 0);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn rotation_waiting_on_revocation_cannot_issue_a_session() {
    let (pool, schema, session) = prepared("revoke").await;
    let mut tx = pool.begin().await.expect("revocation transaction");
    sqlx::query("UPDATE sessions SET state = 'Revoked' WHERE id = $1")
        .bind(session.session_id)
        .execute(&mut *tx)
        .await
        .expect("hold revocation lock");
    let (outcome, ()) = tokio::join!(rotate_session(&pool, &session.token, sessions()), async {
        sqlx::query("SELECT pg_sleep(0.1)").execute(&mut *tx).await.expect("hold lock");
        tx.commit().await.expect("commit revocation");
    });
    assert_matches!(outcome.expect("rotation query"), Rotation::Denied);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("sessions");
    assert_eq!(count, 1);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn rotation_rechecks_access_and_expiry_after_waiting_for_locks() {
    let (pool, schema, session) = prepared("waiting").await;
    let cases = [
        ("UPDATE accounts SET state = 'Suspended'", "UPDATE accounts SET state = 'Active'"),
        ("UPDATE apps SET state = 'Disabled'", "UPDATE apps SET state = 'Active'"),
        ("UPDATE app_grants SET state = 'Revoked'", "UPDATE app_grants SET state = 'Granted'"),
        (
            "UPDATE sessions SET expires_at = clock_timestamp() + interval '50 milliseconds'",
            "UPDATE sessions SET expires_at = clock_timestamp() + interval '1 hour'",
        ),
    ];
    for (change, restore) in cases {
        let mut tx = pool.begin().await.expect("access change");
        sqlx::query(change).execute(&mut *tx).await.expect("hold access lock");
        let (outcome, ()) =
            tokio::join!(rotate_session(&pool, &session.token, sessions()), async {
                sqlx::query("SELECT pg_sleep(0.1)").execute(&mut *tx).await.expect("hold lock");
                tx.commit().await.expect("commit change");
            });
        assert_matches!(outcome.expect("rotation query"), Rotation::Denied, "{change}");
        sqlx::query(restore).execute(&pool).await.expect("restore access");
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("sessions");
    assert_eq!(count, 1, "no successor after a conflicting access change");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn lookup_sees_every_committed_state_change_at_statement_time() {
    let (pool, schema, session) = prepared("lookupwait").await;
    let cases = [
        ("UPDATE accounts SET state = 'Suspended'", "UPDATE accounts SET state = 'Active'"),
        ("UPDATE apps SET state = 'Disabled'", "UPDATE apps SET state = 'Active'"),
        ("UPDATE app_grants SET state = 'Revoked'", "UPDATE app_grants SET state = 'Granted'"),
        ("UPDATE credentials SET state = 'Revoked'", "UPDATE credentials SET state = 'Active'"),
        ("UPDATE identities SET state = 'Disabled'", "UPDATE identities SET state = 'Verified'"),
        ("UPDATE sessions SET state = 'Revoked'", "UPDATE sessions SET state = 'Issued'"),
        (
            "UPDATE sessions SET expires_at = clock_timestamp() - interval '1 second'",
            "UPDATE sessions SET expires_at = clock_timestamp() + interval '1 hour'",
        ),
    ];
    for (change, restore) in cases {
        let mut tx = pool.begin().await.expect("conflicting change");
        sqlx::query(change).execute(&mut *tx).await.expect("hold row lock");
        // A read is not a writer and does not wait for one: while the change is
        // uncommitted the token still authenticates, and nothing blocks.
        let during = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            load_session(&pool, &session.token),
        )
        .await
        .expect("a lookup must not wait for an uncommitted change");
        during.expect("uncommitted changes are not in effect yet");
        tx.commit().await.expect("commit change");
        assert_matches!(
            load_session(&pool, &session.token).await,
            Err(Error::Auth(AuthError::SessionNotFound)),
            "{change}"
        );
        sqlx::query(restore).execute(&pool).await.expect("restore access");
        load_session(&pool, &session.token).await.expect("restored token works");
    }
    cleanup(&pool, &schema).await;
}

/// `/me` is the hottest path and the app row is shared by every principal:
/// taking even a shared lock on it made each read a writer (and a `MultiXact`).
#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn lookup_takes_no_row_locks_at_all() {
    let (pool, schema, session) = prepared("lookuplocks").await;
    let mut writer = pool.begin().await.expect("exclusive holder");
    // Exactly what an administrative app or account change takes first.
    sqlx::query("SELECT 1 FROM apps WHERE id = $1 FOR UPDATE")
        .bind(APP)
        .execute(&mut *writer)
        .await
        .expect("hold the shared app row exclusively");
    let loaded = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        load_session(&pool, &session.token),
    )
    .await
    .expect("a lookup must not wait for the app row");
    assert_eq!(loaded.expect("read while the app row is locked").session_id, session.session_id);
    // Only this test's backends: parallel tests and other databases hold
    // transaction ID locks of their own.
    let locked_by_reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
         WHERE l.locktype IN ('tuple', 'transactionid') AND a.datname = current_database()
           AND a.application_name = $2 AND l.pid <> pg_backend_pid() AND l.pid <> $1",
    )
    .bind(
        sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()")
            .fetch_one(&mut *writer)
            .await
            .expect("writer pid"),
    )
    .bind(schema.to_string())
    .fetch_one(&pool)
    .await
    .expect("inspect locks");
    assert_eq!(locked_by_reads, 0, "a session lookup left row locks behind");
    writer.rollback().await.expect("release");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn reusing_a_rotated_token_revokes_its_whole_family() {
    let (pool, schema, session) = prepared("reuse").await;
    let first = rotated(rotate_session(&pool, &session.token, sessions()).await.expect("rotate"));
    let second = rotated(rotate_session(&pool, &first.token, sessions()).await.expect("rotate"));
    load_session(&pool, &second.token).await.expect("the live successor authenticates");
    // A token that was already rotated is a retired credential. Presenting it
    // is the compromise signal: the whole family ends, and the answer is the
    // same not-authenticated answer an unknown token gets.
    assert_matches!(
        rotate_session(&pool, &session.token, sessions()).await.expect("reuse"),
        Rotation::Denied
    );
    assert_matches!(
        load_session(&pool, &second.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    let states: Vec<String> =
        sqlx::query_scalar("SELECT state FROM sessions").fetch_all(&pool).await.expect("states");
    assert_eq!(states, ["Revoked", "Revoked", "Revoked"]);
    let revocations: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'Revoke'")
            .fetch_one(&pool)
            .await
            .expect("audit");
    assert_eq!(revocations, 3, "one event per ended session");
    // Reuse of an already-revoked token changes nothing further.
    assert_matches!(
        rotate_session(&pool, &first.token, sessions()).await.expect("reuse again"),
        Rotation::Denied
    );
    assert_eq!(states.len(), 3);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn logout_with_a_retired_token_ends_the_live_successor() {
    let (pool, schema, session) = prepared("stalelogout").await;
    let successor =
        rotated(rotate_session(&pool, &session.token, sessions()).await.expect("rotate"));
    // The stale token's logout used to answer true while this one stayed live.
    assert!(revoke_session(&pool, &session.token).await.expect("stale logout"));
    assert_matches!(
        load_session(&pool, &successor.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    assert!(!revoke_session(&pool, &successor.token).await.expect("nothing left to revoke"));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn rotation_never_extends_a_family_past_its_absolute_lifetime() {
    let (pool, schema, session) = prepared("lifetime").await;
    let policy = sessions();
    // A family whose login is older than the maximum lifetime minus the TTL:
    // its successor must stop when the family does, not an hour from now.
    sqlx::query(
        "UPDATE sessions SET root_issued_at = clock_timestamp() - make_interval(secs => $1)",
    )
    .bind(policy.max_lifetime.as_secs() - 60)
    .execute(&pool)
    .await
    .expect("age the family root");
    let successor = rotated(rotate_session(&pool, &session.token, policy).await.expect("rotate"));
    // Every instant here is the database's: against the host clock, a database
    // clock a few milliseconds ahead read as more than sixty seconds left.
    let (root, issued, expires): (
        jiff_sqlx::Timestamp,
        jiff_sqlx::Timestamp,
        jiff_sqlx::Timestamp,
    ) = sqlx::query_as("SELECT root_issued_at, issued_at, expires_at FROM sessions WHERE id = $1")
        .bind(successor.session.session_id)
        .fetch_one(&pool)
        .await
        .expect("successor row");
    let (root, issued, expires) = (root.to_jiff(), issued.to_jiff(), expires.to_jiff());
    assert_eq!(successor.session.expires_at, expires, "reports the stored expiry");
    assert_eq!(
        Some(expires),
        root.checked_add(policy.max_lifetime.duration()).ok(),
        "capped at the family lifetime",
    );
    let remaining = expires.duration_since(issued);
    assert!(
        remaining <= jiff::SignedDuration::from_secs(60)
            && remaining > jiff::SignedDuration::from_secs(30),
        "an hour's TTL cut to the family's last minute, got {remaining:?}",
    );

    // Past the lifetime there is no rotation left at all: reauthentication only.
    sqlx::query(
        "UPDATE sessions SET root_issued_at = clock_timestamp() - make_interval(secs => $1)
         WHERE state = 'Issued'",
    )
    .bind(policy.max_lifetime.as_secs() + 1)
    .execute(&pool)
    .await
    .expect("exhaust the family");
    assert_matches!(
        rotate_session(&pool, &successor.token, policy).await.expect("exhausted"),
        Rotation::Denied
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn rotation_is_throttled_per_session_and_reports_the_remaining_wait() {
    let (pool, schema, session) = prepared("throttle").await;
    let throttled = SessionConfig { min_rotation_interval: 60, ..sessions() };
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM sessions").fetch_one(&pool).await.expect("rows");
    for attempt in 0..3 {
        let outcome = rotate_session(&pool, &session.token, throttled).await.expect("rotate");
        let Rotation::TooSoon(wait) = outcome else {
            panic!("attempt {attempt}: expected a throttled rotation, got {outcome:?}");
        };
        assert!(
            wait > std::time::Duration::from_secs(50) && wait <= std::time::Duration::from_secs(60),
            "{wait:?}",
        );
    }
    // Refusing costs the table nothing: no row, no event, no retirement.
    let after: (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
            .fetch_one(&pool)
            .await
            .expect("rows");
    assert_eq!(after, (before, 1), "only the login's own Issue event");
    load_session(&pool, &session.token).await.expect("a throttled rotation keeps the session");

    // Once the interval has passed, the same session rotates again.
    sqlx::query("UPDATE sessions SET issued_at = clock_timestamp() - interval '61 seconds'")
        .execute(&pool)
        .await
        .expect("age the session");
    let successor =
        rotated(rotate_session(&pool, &session.token, throttled).await.expect("rotate"));
    assert_matches!(
        rotate_session(&pool, &successor.token, throttled).await.expect("fresh successor"),
        Rotation::TooSoon(_),
        "the successor starts its own interval"
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn an_issued_session_must_name_its_credential_and_identity() {
    let (pool, schema, session) = prepared("binding").await;
    let (credential, identity) = seeded_binding(&pool).await;
    let bound: (Option<Uuid>, Option<Uuid>) =
        sqlx::query_as("SELECT credential_id, identity_id FROM sessions WHERE id = $1")
            .bind(session.session_id)
            .fetch_one(&pool)
            .await
            .expect("binding");
    assert_eq!(bound, (Some(credential), Some(identity)));
    // The schema refuses an issued session that names neither, so no writer can
    // create one that escapes the credential and identity checks.
    for columns in ["credential_id = NULL", "identity_id = NULL", "family_id = NULL"] {
        let error =
            sqlx::query(AssertSqlSafe(format!("UPDATE sessions SET {columns} WHERE id = $1")))
                .bind(session.session_id)
                .execute(&pool)
                .await
                .expect_err(columns);
        assert_eq!(
            error.as_database_error().expect("constraint").code().as_deref(),
            Some("23514"),
            "{columns}"
        );
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn rotation_audit_failure_rolls_back_retirement_and_successor() {
    let (pool, schema, session) = prepared("rotateaudit").await;
    sqlx::query("ALTER TABLE events ADD CONSTRAINT reject_rotation CHECK (event_type <> 'Rotate')")
        .execute(&pool)
        .await
        .expect("inject audit failure");
    assert_matches!(rotate_session(&pool, &session.token, sessions()).await, Err(Error::Db(_)));
    load_session(&pool, &session.token).await.expect("source token still authenticates");
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM sessions),
                (SELECT count(*) FROM events WHERE event_type = 'Rotate')",
    )
    .fetch_one(&pool)
    .await
    .expect("rollback counts");
    assert_eq!(counts, (1, 0));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn session_operations_override_nonstandard_isolation_defaults() {
    let (pool, schema, session) = prepared("sessionisolation").await;
    pool.close().await;
    let url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("database URL");
    let options =
        url.parse::<sqlx::postgres::PgConnectOptions>().expect("connect options").options([
            ("search_path", schema.as_str()),
            ("default_transaction_isolation", "repeatable read"),
        ]);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .expect("nonstandard default pool");
    let default: String = sqlx::query_scalar("SHOW transaction_isolation")
        .fetch_one(&pool)
        .await
        .expect("deployment default");
    assert_eq!(default, "repeatable read");

    // A conflicting row update must yield a normal denial, not a serialization
    // failure inherited from the deployment's REPEATABLE READ default.
    let mut tx = pool.begin().await.expect("revocation");
    sqlx::query("UPDATE sessions SET state = 'Revoked' WHERE id = $1")
        .bind(session.session_id)
        .execute(&mut *tx)
        .await
        .expect("hold revocation lock");
    let (rotated, ()) = tokio::join!(rotate_session(&pool, &session.token, sessions()), async {
        sqlx::query("SELECT pg_sleep(0.1)").execute(&mut *tx).await.expect("hold lock");
        tx.commit().await.expect("commit revocation");
    });
    assert_matches!(rotated.expect("no inherited serialization failure"), Rotation::Denied);
    // The read never waited for that revocation, so check it after the commit.
    assert_matches!(
        load_session(&pool, &session.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    let fresh = issue(&pool).await;
    assert!(revoke_session(&pool, &fresh.token).await.expect("revoke under unusual default"));
    cleanup(&pool, &schema).await;
}
