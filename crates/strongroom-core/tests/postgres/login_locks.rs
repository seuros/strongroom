use super::*;
use std::fmt::Write;

const CONTEXT: &str = "SELECT user_id FROM login_context($1, $2, 'email', $3)";

async fn context(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, email: &str) -> Uuid {
    sqlx::query_scalar(CONTEXT)
        .bind(ORG)
        .bind(APP)
        .bind(email)
        .fetch_one(&mut **tx)
        .await
        .expect("locked login context")
}

async fn second_user(pool: &PgPool) -> Uuid {
    sqlx::query_scalar(
        "WITH principal AS (INSERT INTO users DEFAULT VALUES RETURNING id),
         account_added AS (
             INSERT INTO accounts (user_id, org_id, state)
             SELECT id, $1, 'Active' FROM principal
         ), grant_added AS (
             INSERT INTO app_grants (user_id, app_id, state)
             SELECT id, $2, 'Granted' FROM principal
         ), identity_added AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             SELECT $1, id, 'email', 'second@example.com', 'Verified'
             FROM principal RETURNING id, user_id
         ), credential_added AS (
             INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
             SELECT i.user_id, i.id, 'password', 'Active', c.secret_hash
             FROM identity_added i, credentials c WHERE c.user_id = $3
         ) SELECT id FROM principal",
    )
    .bind(ORG)
    .bind(APP)
    .bind(USER)
    .fetch_one(pool)
    .await
    .expect("second independent user")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn independent_users_share_app_access_but_block_disable_and_delete() {
    let (pool, schema) = seeded_database("applocks").await;
    let second = second_user(&pool).await;
    let mut first_tx = pool.begin().await.expect("first context");
    assert_eq!(context(&mut first_tx, "user@example.com").await, USER);
    let mut second_tx = pool.begin().await.expect("second context");
    sqlx::query("SET LOCAL lock_timeout = '500ms'")
        .execute(&mut *second_tx)
        .await
        .expect("bounded lock wait");
    assert_eq!(context(&mut second_tx, "second@example.com").await, second);
    // Both contexts remain open, representing concurrent password work.
    for mutation in ["UPDATE apps SET state = 'Disabled'", "DELETE FROM apps"] {
        let mut writer = pool.begin().await.expect("access writer");
        sqlx::query("SET LOCAL lock_timeout = '100ms'")
            .execute(&mut *writer)
            .await
            .expect("writer timeout");
        let error = sqlx::query(mutation).execute(&mut *writer).await.expect_err("must block");
        assert_eq!(error.as_database_error().expect("DB error").code().as_deref(), Some("55P03"));
        writer.rollback().await.expect("writer rollback");
    }
    first_tx.rollback().await.expect("first rollback");
    second_tx.rollback().await.expect("second rollback");
    sqlx::query("UPDATE apps SET state = 'Disabled'").execute(&pool).await.expect("disable now");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn login_rechecks_app_after_waiting_for_state_change_or_delete() {
    for (label, mutation, expected) in [
        ("appdisable", "UPDATE apps SET state = 'Disabled'", AuthError::AppInactive),
        ("appdelete", "DELETE FROM apps", AuthError::IdentityNotFound),
    ] {
        let (pool, schema) = seeded_database(label).await;
        let mut writer = pool.begin().await.expect("writer");
        let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *writer)
            .await
            .expect("writer PID");
        sqlx::query(mutation).execute(&mut *writer).await.expect("change app access");
        let attempt = login_with_password(
            &pool,
            LoginRequest {
                org_id: ORG,
                app_id: APP,
                identity_kind: "email",
                identity: "user@example.com",
                password: "password123",
            },
            SessionTtl::from_secs(3600).expect("ttl"),
        );
        let (result, ()) = tokio::join!(attempt, async {
            passwords::wait_for_login(&pool, blocker).await;
            writer.commit().await.expect("commit change");
        });
        assert_matches!(result, Err(Error::Auth(reason)) if reason == expected);
        let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
            .fetch_one(&pool)
            .await
            .expect("no session");
        assert_eq!(issued, 0);
        cleanup(&pool, &schema).await;
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn login_does_not_contend_with_rotation_lock_order() {
    let (pool, schema) = seeded_database("lockorder").await;
    let mut rotator = pool.begin().await.expect("rotator");
    // Exactly what rotate_session holds before inserting a successor session,
    // whose user foreign key then needs a lock login must not be waiting for.
    sqlx::query(
        "SELECT 1 FROM accounts a
         JOIN app_grants ag ON ag.user_id = a.user_id
         JOIN identities i ON i.user_id = a.user_id
         WHERE a.user_id = $1 AND a.org_id = $2 AND ag.app_id = $3
         FOR SHARE OF a, ag, i",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .execute(&mut *rotator)
    .await
    .expect("shared access locks");
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        passwords::attempt(&pool, "user@example.com", "password123"),
    )
    .await
    .expect("login must not wait for shared access locks")
    .expect("login");

    // The successor insert needs a key-share lock on the user row; login must
    // have released its own user lock by now instead of deadlocking.
    let (credential, identity) = seeded_binding(&pool).await;
    sqlx::query(
        "INSERT INTO sessions
             (user_id, org_id, app_id, state, token_digest, credential_id, identity_id, expires_at)
         VALUES ($1, $2, $3, 'Issued', $4, $5, $6, clock_timestamp() + interval '1 hour')",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .bind(&SessionToken::generate().expect("successor token").digest().as_bytes()[..])
    .bind(credential)
    .bind(identity)
    .execute(&mut *rotator)
    .await
    .expect("successor insert after login committed");
    rotator.commit().await.expect("commit rotation");
    cleanup(&pool, &schema).await;
}

/// Synthetic bcrypt cost-10 hash of "password123"; only its cost matters here.
const BCRYPT_10: &str = "$2b$10$dPCDHRh14E0/RreYnnh45eG2bypXTiJSlql/bgsT/5tMKzqELDUHy";

/// Transactions sitting idle while holding locks on this schema's tables.
async fn idle_lock_holders(pool: &PgPool, schema: &SchemaName) -> i64 {
    sqlx::query_scalar(
        "SELECT count(DISTINCT act.pid) FROM pg_stat_activity act
         JOIN pg_locks l ON l.pid = act.pid
         JOIN pg_class c ON c.oid = l.relation AND c.relnamespace = $1::regnamespace
         WHERE act.state = 'idle in transaction'
           AND clock_timestamp() - act.state_change > interval '50 milliseconds'",
    )
    .bind(schema.as_str())
    .fetch_one(pool)
    .await
    .expect("inspect idle lock holders")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn password_verification_never_holds_row_locks() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let (pool, schema) = seeded_database("verifylocks").await;
    let session = issue(&pool).await;
    sqlx::query("UPDATE credentials SET secret_hash = $1")
        .bind(BCRYPT_10)
        .execute(&pool)
        .await
        .expect("costly credential");
    let done = AtomicBool::new(false);
    let started = Instant::now();
    let (attempts, (samples, worst, holders)) = tokio::join!(
        async {
            let attempts = tokio::join!(
                passwords::attempt(&pool, "user@example.com", "wrong"),
                passwords::attempt(&pool, "user@example.com", "wrong"),
            );
            done.store(true, Ordering::Release);
            attempts
        },
        async {
            let (mut samples, mut worst, mut holders) = (0_u32, Duration::ZERO, 0);
            while !done.load(Ordering::Acquire) {
                let probe = Instant::now();
                load_session(&pool, &session.token).await.expect("session lookup during verify");
                worst = worst.max(probe.elapsed());
                holders += idle_lock_holders(&pool, &schema).await;
                samples += 1;
            }
            (samples, worst, holders)
        }
    );
    let elapsed = started.elapsed();
    for attempt in [attempts.0, attempts.1] {
        assert_matches!(attempt, Err(Error::Auth(AuthError::InvalidCredentials)));
    }
    assert!(elapsed > Duration::from_millis(100), "verification window too short: {elapsed:?}");
    assert!(samples > 5, "too few samples to observe the verification window: {samples}");
    assert_eq!(holders, 0, "a transaction held this schema's rows while hashing");
    assert!(worst < Duration::from_millis(150), "session lookup was blocked for {worst:?}");
    cleanup(&pool, &schema).await;
}

async fn version_four(pool: &PgPool, schema: &SchemaName) {
    let mut sql = migrations::render_schema(schema);
    for migration in [
        include_str!("../../migrations/002_session_access.sql"),
        include_str!("../../migrations/003_password_credentials.sql"),
        include_str!("../../migrations/004_session_secrets.sql"),
    ] {
        sql.push_str(&migration.replace("{{schema}}", schema.as_str()));
    }
    write!(
        sql,
        "CREATE TABLE {schema}._strongroom_migrations (
             version bigint PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()
         ); INSERT INTO {schema}._strongroom_migrations (version) VALUES (1),(2),(3),(4)"
    )
    .expect("write ledger SQL");
    sqlx::raw_sql(AssertSqlSafe(sql)).execute(pool).await.expect("genuine version four");
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn app_lock_upgrade_is_atomic_and_preserves_existing_tokens() {
    let (pool, schema) = database("v5upgrade").await;
    version_four(&pool, &schema).await;
    seed(&pool).await;
    let token = preexisting_session(&pool).await;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE FUNCTION {schema}.fail_v5() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected ledger failure'; END $$;
         CREATE TRIGGER fail_v5 BEFORE INSERT ON {schema}._strongroom_migrations
         FOR EACH ROW WHEN (NEW.version = 5) EXECUTE FUNCTION {schema}.fail_v5()"
    )))
    .execute(&pool)
    .await
    .expect("injected failure");
    assert!(migrations::run(&pool, &schema).await.is_err());
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _strongroom_migrations")
        .fetch_one(&pool)
        .await
        .expect("old ledger");
    assert_eq!(version, 4);
    let old: String = sqlx::query_scalar(
        "SELECT pg_get_functiondef('login_context(uuid,uuid,text,text)'::regprocedure)",
    )
    .fetch_one(&pool)
    .await
    .expect("old function restored");
    assert!(old.contains("FOR UPDATE OF i, u, a, app, ag, c"));
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP TRIGGER fail_v5 ON {schema}._strongroom_migrations; DROP FUNCTION {schema}.fail_v5()"
    )))
    .execute(&pool)
    .await
    .expect("remove injection");
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade"),
        MigrationOutcome::Upgraded { from: 4, to: 8 }
    );
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("repeat"),
        MigrationOutcome::AlreadyPresent
    );
    // Migration 008 revokes sessions issued before the credential binding
    // existed: they cannot be checked against a credential any more.
    assert_matches!(
        load_session(&pool, &token).await,
        Err(Error::Auth(AuthError::SessionNotFound)),
        "a pre-binding session must not survive the upgrade"
    );
    issue(&pool).await;
    cleanup(&pool, &schema).await;
}
