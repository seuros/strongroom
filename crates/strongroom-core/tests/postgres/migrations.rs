use super::*;
use strongroom_core::auth::session::SessionToken;

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn version_eighteen_preserves_a_non_owner_recovery_callers_access() {
    let (pool, schema) = database("recoveryacl").await;
    genuine_version(&pool, &schema, 17).await;
    seed(&pool).await;
    // Roll the new role, all its grants and the staged upgrade back together.
    let mut tx = pool.begin().await.expect("begin upgrade");
    let role = format!("{schema}_serving");
    let sql = format!(
        "CREATE ROLE {role} NOLOGIN;
         GRANT {role} TO CURRENT_USER;
         GRANT USAGE ON SCHEMA {schema} TO {role};
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema} TO {role};
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {schema} TO {role};"
    );
    sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut *tx).await.expect("v17 serving grants");
    let upgrade = include_str!("../../migrations/018_passwordless_registration.sql");
    sqlx::raw_sql(AssertSqlSafe(upgrade.replace("{{schema}}", schema.as_str())))
        .execute(&mut *tx)
        .await
        .expect("upgrade to v18");
    sqlx::raw_sql(AssertSqlSafe(format!("SET LOCAL ROLE {role}")))
        .execute(&mut *tx)
        .await
        .expect("serve without ownership");
    let digest = &[0xfd_u8; 32][..];
    let issued: String = sqlx::query_scalar(
        "SELECT outcome FROM issue_recovery_token($1,$2,'email','user@example.com',$3,600)",
    )
    .bind(ORG)
    .bind(APP)
    .bind(digest)
    .fetch_one(&mut *tx)
    .await
    .expect("issue after upgrade");
    assert_eq!(issued, "issued");
    let completed: String =
        sqlx::query_scalar("SELECT outcome FROM complete_recovery($1,$2,$3,$4)")
            .bind(ORG)
            .bind(APP)
            .bind(digest)
            .bind(&*SEED_HASH)
            .fetch_one(&mut *tx)
            .await
            .expect("complete after upgrade");
    assert_eq!(completed, "recovered");
    tx.rollback().await.expect("remove test role");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn version_fourteen_preserves_password_sessions_and_guards_pending_totp() {
    const INSERT_TOTP: &str =
        "INSERT INTO credentials (user_id, kind, state, secret_hash, encrypted_secret)
         VALUES ($1, 'totp', $2, '', $3)";
    let (pool, schema) = database("v14mfa").await;
    genuine_version(&pool, &schema, 13).await;
    seed(&pool).await;
    // Today's login statements write `amr`, which version 13 lacks.
    let (credential, identity) = seeded_binding(&pool).await;
    let token = preexisting_bound_session(&pool, USER, identity, credential).await;
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade version 13"),
        MigrationOutcome::Upgraded { from: 13, to: migrations::LATEST_VERSION }
    );
    let amr: Vec<String> = sqlx::query_scalar("SELECT amr FROM sessions WHERE token_digest = $1")
        .bind(&token.digest().as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("session factors");
    assert_eq!(amr, ["pwd"]);
    load_session(&pool, &token).await.expect("password session survives");

    for (state, secret, accepted) in [
        ("Active", vec![0_u8; 48], false),
        ("Pending", vec![0_u8; 47], false),
        ("Pending", vec![0_u8; 48], true),
        ("Pending", vec![0_u8; 48], false),
    ] {
        let result =
            sqlx::query(INSERT_TOTP).bind(USER).bind(state).bind(secret).execute(&pool).await;
        assert_eq!(result.is_ok(), accepted, "{result:?}");
    }
    cleanup(&pool, &schema).await;
}

const STAGED_SESSION_SECRETS_SQL: &str = include_str!("../../migrations/004_session_secrets.sql");
const INSERT_SECRET_SESSION_SQL: &str =
    "INSERT INTO sessions (user_id, org_id, app_id, state, token_digest, expires_at)
     VALUES ($1, $2, $3, 'Issued', $4, clock_timestamp() + interval '1 hour') RETURNING id";

async fn secret_upgrade_fixture(label: &str) -> (PgPool, SchemaName, Uuid) {
    let (pool, schema) = database(label).await;
    // Build the real version-3 schema independently of the current migrator.
    genuine_version(&pool, &schema, 3).await;
    seed(&pool).await;
    let legacy = sqlx::query_scalar(
        "INSERT INTO sessions (user_id, org_id, app_id, state, expires_at)
         VALUES ($1, $2, $3, 'Issued', clock_timestamp() + interval '1 hour') RETURNING id",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("legacy UUID-only session");
    (pool, schema, legacy)
}

async fn insert_secret_session(pool: &PgPool, digest: Option<&[u8]>) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(INSERT_SECRET_SESSION_SQL)
        .bind(USER)
        .bind(ORG)
        .bind(APP)
        .bind(digest)
        .fetch_one(pool)
        .await
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn startup_upgrades_version_three_once_without_revoking_new_tokens() {
    let (pool, schema, legacy) = secret_upgrade_fixture("v3secrets").await;
    sqlx::query(
        "INSERT INTO sessions (user_id, org_id, app_id, state, expires_at)
         SELECT user_id, org_id, app_id, 'Rotated', expires_at FROM sessions WHERE id = $1",
    )
    .bind(legacy)
    .execute(&pool)
    .await
    .expect("legacy retired bearer");
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade version 3"),
        MigrationOutcome::Upgraded { from: 3, to: migrations::LATEST_VERSION }
    );
    let states: Vec<String> = sqlx::query_scalar("SELECT state FROM sessions")
        .fetch_all(&pool)
        .await
        .expect("legacy states");
    assert_eq!(states, ["Revoked", "Revoked"]);
    let fresh = issue(&pool).await;
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("repeat startup"),
        MigrationOutcome::AlreadyPresent
    );
    load_session(&pool, &fresh.token).await.expect("new token survives repeat startup");
    let revocations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type = 'Revoke'
         AND meta->>'reason' = 'session_secret_migration'",
    )
    .fetch_one(&pool)
    .await
    .expect("migration audit count");
    assert_eq!(revocations, 2, "no duplicate migration events on restart");
    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _strongroom_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .expect("version history");
    assert!(versions.iter().copied().eq(1..=migrations::LATEST_VERSION), "{versions:?}");
    cleanup(&pool, &schema).await;
}

async fn assert_secret_upgrade_invariants(pool: &PgPool, schema: &SchemaName, legacy: Uuid) {
    let old: (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT state, token_digest FROM sessions WHERE id = $1")
            .bind(legacy)
            .fetch_one(pool)
            .await
            .expect("legacy session preserved");
    assert_eq!(old, ("Revoked".to_owned(), None));
    let migration_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE subject_id = $1 AND event_type = 'Revoke'
         AND actor_type = 'system' AND meta->>'reason' = 'session_secret_migration'",
    )
    .bind(legacy)
    .fetch_one(pool)
    .await
    .expect("non-secret migration audit");
    assert_eq!(migration_events, 1);
    for signature in ["session_context(uuid)", "rotate_session(uuid,bigint)"] {
        let removed: bool = sqlx::query_scalar("SELECT to_regprocedure($1) IS NULL")
            .bind(format!("{schema}.{signature}"))
            .fetch_one(pool)
            .await
            .expect("old entry point removed");
        assert!(removed, "{signature}");
    }
    for digest in [None, Some(vec![0; 31]), Some(vec![0; 33])] {
        let error = insert_secret_session(pool, digest.as_deref())
            .await
            .expect_err("missing or malformed digest must fail");
        assert_eq!(
            error.as_database_error().expect("database constraint").code().as_deref(),
            Some("23514")
        );
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn staged_session_secrets_enforce_digest_lifecycle_and_atomic_rotation() {
    let (pool, schema, legacy) = secret_upgrade_fixture("stagedsecret").await;
    let mut tx = pool.begin().await.expect("migration transaction");
    sqlx::raw_sql(AssertSqlSafe(STAGED_SESSION_SECRETS_SQL.replace("{{schema}}", schema.as_str())))
        .execute(&mut *tx)
        .await
        .expect("staged SQL");
    tx.commit().await.expect("commit staged SQL");
    assert_secret_upgrade_invariants(&pool, &schema, legacy).await;
    let first = SessionToken::generate().expect("first token").digest();
    let second = SessionToken::generate().expect("second token").digest();
    let successor = SessionToken::generate().expect("successor token").digest();
    let first_id = insert_secret_session(&pool, Some(&first.as_bytes()[..]))
        .await
        .expect("token-backed session");
    insert_secret_session(&pool, Some(&second.as_bytes()[..]))
        .await
        .expect("another token-backed session");
    let loaded: Uuid = sqlx::query_scalar("SELECT session_id FROM session_context($1)")
        .bind(&first.as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("digest lookup");
    assert_eq!(loaded, first_id);
    let public_id_lookup: i64 = sqlx::query_scalar("SELECT count(*) FROM session_context($1)")
        .bind(&first_id.as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("public ID is not a digest");
    assert_eq!(public_id_lookup, 0);

    // A duplicate successor must roll back retirement of the source row.
    let error = sqlx::query("SELECT * FROM rotate_session($1, $2, 3600)")
        .bind(&first.as_bytes()[..])
        .bind(&second.as_bytes()[..])
        .execute(&pool)
        .await
        .expect_err("digest reuse");
    assert_eq!(
        error.as_database_error().expect("database constraint").code().as_deref(),
        Some("23505")
    );
    let state: String = sqlx::query_scalar("SELECT state FROM sessions WHERE id = $1")
        .bind(first_id)
        .fetch_one(&pool)
        .await
        .expect("source state after failed rotation");
    assert_eq!(state, "Issued");
    let failed_events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'Rotate'")
            .fetch_one(&pool)
            .await
            .expect("failed rotation audit rollback");
    assert_eq!(failed_events, 0);

    let successor_id: Uuid =
        sqlx::query_scalar("SELECT session_id FROM rotate_session($1, $2, 3600)")
            .bind(&first.as_bytes()[..])
            .bind(&successor.as_bytes()[..])
            .fetch_one(&pool)
            .await
            .expect("rotate by digest");
    assert_ne!(successor_id, first_id);
    let retired_lookup: i64 = sqlx::query_scalar("SELECT count(*) FROM session_context($1)")
        .bind(&first.as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("retired token denied");
    assert_eq!(retired_lookup, 0);
    let replay: i64 = sqlx::query_scalar("SELECT count(*) FROM rotate_session($1, $2, 3600)")
        .bind(&first.as_bytes()[..])
        .bind(&second.as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("retired token cannot rotate");
    assert_eq!(replay, 0);

    let unrelated_revoke: bool = sqlx::query_scalar("SELECT revoke_session($1)")
        .bind(&successor_id.as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("public ID cannot revoke");
    assert!(!unrelated_revoke);
    for expected in [true, false] {
        let revoked: bool = sqlx::query_scalar("SELECT revoke_session($1)")
            .bind(&successor.as_bytes()[..])
            .fetch_one(&pool)
            .await
            .expect("idempotent digest revoke");
        assert_eq!(revoked, expected);
    }
    let events: Vec<String> =
        sqlx::query_scalar("SELECT event_type FROM events WHERE subject_id = $1 ORDER BY at, id")
            .bind(successor_id)
            .fetch_all(&pool)
            .await
            .expect("successor audit");
    assert_eq!(events, ["Rotate", "Revoke"]);

    // This test applies the staged SQL directly, not through the startup ledger.
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _strongroom_migrations")
        .fetch_one(&pool)
        .await
        .expect("startup version unchanged");
    assert_eq!(version, 3);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn staged_session_secret_upgrade_failure_restores_uuid_schema_and_sessions() {
    let (pool, schema, legacy) = secret_upgrade_fixture("secretrollback").await;
    let mut tx = pool.begin().await.expect("migration transaction");
    sqlx::raw_sql(AssertSqlSafe(STAGED_SESSION_SECRETS_SQL.replace("{{schema}}", schema.as_str())))
        .execute(&mut *tx)
        .await
        .expect("staged SQL");
    assert!(sqlx::query("SELECT 1 / 0").execute(&mut *tx).await.is_err());
    tx.rollback().await.expect("rollback failed upgrade");

    let restored: i64 = sqlx::query_scalar("SELECT count(*) FROM session_context($1)")
        .bind(legacy)
        .fetch_one(&pool)
        .await
        .expect("UUID schema restored");
    assert_eq!(restored, 1);
    let columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'sessions' AND column_name = 'token_digest'",
    )
    .bind(schema.as_str())
    .fetch_one(&pool)
    .await
    .expect("new column rolled back");
    assert_eq!(columns, 0);
    let revokes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'Revoke'")
            .fetch_one(&pool)
            .await
            .expect("migration revocations rolled back");
    assert_eq!(revokes, 0);
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _strongroom_migrations")
        .fetch_one(&pool)
        .await
        .expect("ledger preserved");
    assert_eq!(version, 3);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn legacy_upgrade_preserves_data_and_patches_session_functions() {
    let (pool, schema) = database("legacy").await;
    sqlx::raw_sql(AssertSqlSafe(migrations::render_schema(&schema)))
        .execute(&pool)
        .await
        .expect("legacy bootstrap");
    seed(&pool).await;
    // New kernel code needs the credential_id returned by migration 003.
    // Seed a pre-upgrade session directly instead of calling the new login API.
    let session: Uuid = sqlx::query_scalar(
        "INSERT INTO sessions (user_id, org_id, app_id, state, expires_at)
         VALUES ($1, $2, $3, 'Issued', now() + interval '1 hour') RETURNING id",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("legacy session");
    // Model a deployment whose legacy UUID default depended on a local helper.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE FUNCTION {schema}.legacy_uuid() RETURNS uuid
         LANGUAGE SQL AS 'SELECT uuidv7()';
         ALTER TABLE {schema}.sessions ALTER COLUMN id SET DEFAULT {schema}.legacy_uuid()"
    )))
    .execute(&pool)
    .await
    .expect("legacy default");
    sqlx::query("UPDATE accounts SET state = 'Suspended'").execute(&pool).await.expect("suspend");
    let legacy_lookup: i64 = sqlx::query_scalar("SELECT count(*) FROM session_context($1)")
        .bind(session)
        .fetch_one(&pool)
        .await
        .expect("legacy UUID lookup");
    assert_eq!(legacy_lookup, 1, "legacy lookup ignores suspension");
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade"),
        MigrationOutcome::Upgraded { from: 1, to: migrations::LATEST_VERSION }
    );
    let retired: String = sqlx::query_scalar("SELECT state FROM sessions WHERE id = $1")
        .bind(session)
        .fetch_one(&pool)
        .await
        .expect("legacy session invalidated");
    assert_eq!(retired, "Revoked");
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE id = $1")
        .bind(session)
        .fetch_one(&pool)
        .await
        .expect("preserved session");
    assert_eq!(count, 1);
    sqlx::raw_sql(AssertSqlSafe(format!("DROP FUNCTION {schema}.legacy_uuid()")))
        .execute(&pool)
        .await
        .expect("upgraded defaults no longer depend on the legacy helper");
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("repeat"),
        MigrationOutcome::AlreadyPresent
    );
    cleanup(&pool, &schema).await;
}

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

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn failed_upgrade_rolls_back_ledger_and_earlier_ddl() {
    let (pool, schema) = database("rollback").await;
    sqlx::raw_sql(AssertSqlSafe(migrations::render_schema(&schema)))
        .execute(&pool)
        .await
        .expect("legacy bootstrap");
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER TABLE {schema}.sessions ALTER COLUMN id SET DEFAULT uuidv4();
         ALTER TABLE {schema}.apps DROP COLUMN state"
    )))
    .execute(&pool)
    .await
    .expect("damaged baseline");
    assert!(migrations::run(&pool, &schema).await.is_err());
    let ledger: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
        .bind(format!("{schema}._strongroom_migrations"))
        .fetch_one(&pool)
        .await
        .expect("ledger check");
    assert_eq!(ledger, None);
    let default: String = sqlx::query_scalar(
        "SELECT column_default FROM information_schema.columns
         WHERE table_schema = $1 AND table_name = 'sessions' AND column_name = 'id'",
    )
    .bind(schema.as_str())
    .fetch_one(&pool)
    .await
    .expect("session default");
    assert_eq!(default, "uuidv4()", "DDL before the failing statement must roll back");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_migration_gives_up_on_a_busy_table_instead_of_queueing_traffic_behind_it() {
    let (pool, schema) = database("busytable").await;
    genuine_version(&pool, &schema, 9).await;
    // A long transaction that has read `events`, as a busy login or report has.
    let mut reader = pool.begin().await.expect("reader");
    sqlx::query("SELECT count(*) FROM events").execute(&mut *reader).await.expect("read events");
    let started = std::time::Instant::now();
    let error = migrations::run(&pool, &schema).await.expect_err("the events lock is taken");
    let waited = started.elapsed();
    assert_eq!(
        error.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref(),
        Some("55P03"),
        "lock_not_available: {error}"
    );
    assert!(waited >= std::time::Duration::from_secs(3), "{waited:?}");
    assert!(waited < std::time::Duration::from_secs(9), "the serving bound is 10s: {waited:?}");
    // Nothing of 010 stayed behind, and the reader was never disturbed.
    let (version, tokens_reshaped): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT max(version) FROM _strongroom_migrations),
                EXISTS (SELECT 1 FROM information_schema.columns
                        WHERE table_schema = $1 AND table_name = 'tokens'
                          AND column_name = 'token_digest')",
    )
    .bind(schema.as_str())
    .fetch_one(&mut *reader)
    .await
    .expect("rolled back");
    assert_eq!((version, tokens_reshaped), (9, false));
    reader.commit().await.expect("reader done");
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("retry"),
        MigrationOutcome::Upgraded { from: 9, to: migrations::LATEST_VERSION }
    );
    cleanup(&pool, &schema).await;
}
