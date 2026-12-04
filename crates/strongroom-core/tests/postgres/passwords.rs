use super::*;

// Ruby bcrypt 3.1.22 fixture for "legacy-pässword".
pub const LEGACY: &str = "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6";

pub async fn attempt(
    pool: &PgPool,
    email: &str,
    password: &str,
) -> Result<strongroom_core::auth::login::LoginResult, Error> {
    login_with_password(
        pool,
        LoginRequest {
            org_id: ORG,
            app_id: APP,
            identity_kind: "email",
            identity: email,
            password,
        },
        SessionTtl::from_secs(3600).expect("ttl"),
    )
    .await
}

async fn stored_hash(pool: &PgPool, credential: Uuid) -> String {
    sqlx::query_scalar("SELECT secret_hash FROM credentials WHERE id = $1")
        .bind(credential)
        .fetch_one(pool)
        .await
        .expect("stored hash")
}

async fn make_legacy(pool: &PgPool) -> Uuid {
    sqlx::query_scalar("UPDATE credentials SET secret_hash = $1 RETURNING id")
        .bind(LEGACY)
        .fetch_one(pool)
        .await
        .expect("legacy credential")
}

async fn insert_password(
    pool: &PgPool,
    identity: Option<Uuid>,
    state: &str,
    hash: &str,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'password', $3, $4) RETURNING id",
    )
    .bind(USER)
    .bind(identity)
    .bind(state)
    .bind(hash)
    .fetch_one(pool)
    .await
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn login_expiry_is_the_stored_database_value() {
    let (pool, schema) = seeded_database("expiry").await;
    // MOCKED: a trigger stands in for any database-side rewrite of the stored
    // expiry. On Linux the real one is Postgres truncating the app clock's
    // nanoseconds to microseconds, which the adapter sees as a mismatch.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE FUNCTION {schema}.shift_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN NEW.expires_at := date_trunc('second', NEW.expires_at) - interval '7 minutes';
         RETURN NEW; END $$;
         CREATE TRIGGER shift_expiry BEFORE INSERT ON {schema}.sessions
         FOR EACH ROW EXECUTE FUNCTION {schema}.shift_expiry()"
    )))
    .execute(&pool)
    .await
    .expect("expiry rewrite");
    let login = attempt(&pool, "user@example.com", "password123").await.expect("login");
    let stored: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT expires_at FROM sessions WHERE id = $1")
            .bind(login.session_id)
            .fetch_one(&pool)
            .await
            .expect("stored expiry");
    assert_eq!(login.expires_at, stored.to_jiff(), "login must return the stored expiry");
    let loaded = load_session(&pool, &login.token).await.expect("load session");
    assert_eq!(loaded.expires_at, login.expires_at, "/me and login must agree");
    cleanup(&pool, &schema).await;
}

// Ruby bcrypt 3.1.22 fixture for "password123" at bcrypt-ruby's default cost 12.
const BCRYPT_12: &str = "$2a$12$Mg2O49VUk1L.atXltkEICezKP8MUfaZejcDid.N0g89FIjEez3p5O";

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn refusals_cost_as_much_as_the_most_expensive_stored_credential() {
    let (pool, schema) = seeded_database("refusalcost").await;
    sqlx::query("UPDATE credentials SET secret_hash = $1")
        .bind(BCRYPT_12)
        .execute(&pool)
        .await
        .expect("expensive stored credential");
    let (known, verified) = timed_refusal(&pool, "user@example.com").await;
    assert_matches!(verified, Err(Error::Auth(AuthError::InvalidCredentials)));
    // Default Argon2id dummy work is a small fraction of a bcrypt-12 check, so
    // an unknown identity would otherwise be identifiable by response time.
    let (unknown, result) = timed_refusal(&pool, "missing@example.com").await;
    assert_matches!(result, Err(Error::Auth(AuthError::IdentityNotFound)));
    assert!(unknown * 2 >= known, "unknown identity refused in {unknown:?}, not {known:?}");
    // Inactive layers pay the same credential's own verification cost.
    sqlx::query("UPDATE accounts SET state = 'Suspended'").execute(&pool).await.expect("suspend");
    let (inactive, result) = timed_refusal(&pool, "user@example.com").await;
    assert_matches!(result, Err(Error::Auth(AuthError::AccountInactive)));
    assert!(inactive * 2 >= known, "inactive account refused in {inactive:?}, not {known:?}");
    // A state the machines do not declare is a server error, not a cheap probe.
    sqlx::raw_sql(
        "ALTER TABLE accounts DROP CONSTRAINT accounts_state_check;
         UPDATE accounts SET state = 'Bogus'",
    )
    .execute(&pool)
    .await
    .expect("corrupt a stored state");
    let (corrupted, result) = timed_refusal(&pool, "user@example.com").await;
    assert_matches!(result, Err(Error::Db(_)));
    assert!(corrupted * 2 >= known, "corrupted state refused in {corrupted:?}, not {known:?}");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn an_upgraded_credential_answers_as_slowly_as_the_most_expensive_one() {
    let (pool, schema) = seeded_database("padding").await;
    // A mixed inventory: this principal still has the expensive bcrypt record,
    // the seeded one has already been upgraded to Argon2id.
    let legacy: Uuid = sqlx::query_scalar(
        "WITH principal AS (INSERT INTO users DEFAULT VALUES RETURNING id),
         membership AS (
             INSERT INTO accounts (user_id, org_id, state)
             SELECT id, $1, 'Active' FROM principal
         ), granted AS (
             INSERT INTO app_grants (user_id, app_id, state)
             SELECT id, $2, 'Granted' FROM principal
         ), ident AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             SELECT $1, id, 'email', 'legacy@example.com', 'Verified'
             FROM principal RETURNING id, user_id
         ), credential AS (
             INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
             SELECT user_id, id, 'password', 'Active', $3 FROM ident
         ) SELECT id FROM principal",
    )
    .bind(ORG)
    .bind(APP)
    .bind(BCRYPT_12)
    .fetch_one(&pool)
    .await
    .expect("bcrypt-12 principal");
    assert_ne!(legacy, USER);

    // Measure the expensive class first, which also sizes the padding from a
    // credential the login path read.
    let (expensive, result) = timed_refusal(&pool, "legacy@example.com").await;
    assert_matches!(result, Err(Error::Auth(AuthError::InvalidCredentials)));
    let (upgraded, result) = timed_refusal(&pool, "user@example.com").await;
    assert_matches!(result, Err(Error::Auth(AuthError::InvalidCredentials)));
    let (unknown, result) = timed_refusal(&pool, "missing@example.com").await;
    assert_matches!(result, Err(Error::Auth(AuthError::IdentityNotFound)));
    // A successful login pays the same padding as a refusal does.
    let started = std::time::Instant::now();
    attempt(&pool, "user@example.com", "password123").await.expect("login");
    let success = started.elapsed();

    // Argon2id verification is a small fraction of a bcrypt-12 check, so
    // without padding an already-upgraded principal is identifiable by how
    // fast it answers, whether the answer is a refusal or a session.
    for (label, measured) in
        [("refusal", upgraded), ("unknown identity", unknown), ("success", success)]
    {
        assert!(
            measured * 2 >= expensive,
            "{label} answered in {measured:?}, the most expensive class takes {expensive:?}",
        );
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_bcrypt_inventory_is_served_by_its_index() {
    use strongroom_core::auth::login::BCRYPT_INVENTORY_SQL;

    let (pool, schema) = seeded_database("inventory").await;
    sqlx::query("UPDATE credentials SET secret_hash = $1")
        .bind(BCRYPT_12)
        .execute(&pool)
        .await
        .expect("bcrypt inventory");
    let mut tx = pool.begin().await.expect("plan transaction");
    // Refusal sizing re-reads this every minute; on a large credentials table a
    // sequential scan per interval is not acceptable. Disabling sequential
    // scans proves the index can answer *this* text: a drifted expression or
    // predicate would leave the planner no index to choose.
    sqlx::query("SET LOCAL enable_seqscan = off").execute(&mut *tx).await.expect("plan setting");
    let plan: Vec<String> =
        sqlx::query_scalar(AssertSqlSafe(format!("EXPLAIN (COSTS off) {BCRYPT_INVENTORY_SQL}")))
            .fetch_all(&mut *tx)
            .await
            .expect("query plan");
    let plan = plan.join("\n");
    // The whole point is reading one index entry: Postgres rewrites `max()`
    // over an indexed expression into an ordered scan with `LIMIT 1`. An index
    // whose expression or predicate drifted leaves an `Aggregate` over every
    // matching row instead, which is the scan this index exists to avoid.
    assert!(plan.contains("credentials_bcrypt_cost_idx"), "{plan}");
    assert!(plan.contains("Limit"), "{plan}");
    assert!(!plan.contains("Aggregate") && !plan.contains("Seq Scan"), "{plan}");
    tx.rollback().await.expect("discard plan settings");
    let cost: Option<i32> =
        sqlx::query_scalar(BCRYPT_INVENTORY_SQL).fetch_one(&pool).await.expect("inventory");
    assert_eq!(cost, Some(12));
    cleanup(&pool, &schema).await;
}

/// How long a refused login took, and why it was refused.
async fn timed_refusal(
    pool: &PgPool,
    identity: &str,
) -> (std::time::Duration, Result<strongroom_core::auth::login::LoginResult, Error>) {
    let started = std::time::Instant::now();
    let result = attempt(pool, identity, "wrong").await;
    (started.elapsed(), result)
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn email_logins_canonicalize_like_rails_and_collide_in_the_database() {
    let (pool, schema) = seeded_database("canonical").await;
    // Exactly what a Rails `email.strip.downcase` lookup would have accepted.
    for identity in [" user@example.com ", "User@Example.COM", "\tUSER@EXAMPLE.COM\n"] {
        let login = attempt(&pool, identity, "password123").await.expect(identity);
        assert_eq!(login.user_id, USER);
    }
    for identity in ["user@example.com\u{7}", " ", "other@example.com"] {
        assert_matches!(
            attempt(&pool, identity, "password123").await,
            Err(Error::Auth(AuthError::IdentityNotFound)),
            "{identity:?}"
        );
    }
    // Non-canonical and case-variant rows are refused by the schema itself.
    for value in ["User@Example.COM", " user@example.com", "USER@EXAMPLE.COM"] {
        let error = sqlx::query(
            "INSERT INTO identities (org_id, user_id, kind, value, state)
             VALUES ($1, $2, 'email', $3, 'Verified')",
        )
        .bind(ORG)
        .bind(USER)
        .bind(value)
        .execute(&pool)
        .await
        .expect_err(value);
        // 23514 check violation for a non-canonical value, 23505 for a collision.
        assert_matches!(
            error.as_database_error().expect("db error").code().as_deref(),
            Some("23514" | "23505"),
            "{value}"
        );
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn argon_records_below_policy_are_rehashed_on_successful_login() {
    let (pool, schema) = seeded_database("argonrehash").await;
    let credential: Uuid =
        sqlx::query_scalar("UPDATE credentials SET secret_hash = $1 RETURNING id")
            .bind(weak_argon("password123"))
            .fetch_one(&pool)
            .await
            .expect("weak credential");
    attempt(&pool, "user@example.com", "password123").await.expect("login");
    let upgraded = stored_hash(&pool, credential).await;
    assert!(upgraded.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{upgraded}");
    let audited: Vec<Uuid> = sqlx::query_scalar(
        "SELECT subject_id FROM events WHERE event_type = 'PasswordHashUpgrade'",
    )
    .fetch_all(&pool)
    .await
    .expect("upgrade audit");
    assert_eq!(audited, [credential]);
    // A current-policy record is then left alone.
    attempt(&pool, "user@example.com", "password123").await.expect("second login");
    assert_eq!(stored_hash(&pool, credential).await, upgraded);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn unavailable_logins_keep_internal_reasons_without_upgrades_or_sessions() {
    let (pool, schema) = seeded_database("refusals").await;
    let credential = make_legacy(&pool).await;
    let cases = [
        ("SELECT 1", "SELECT 1", "missing@example.com", AuthError::IdentityNotFound),
        (
            "UPDATE apps SET state = 'Disabled'",
            "UPDATE apps SET state = 'Active'",
            "user@example.com",
            AuthError::AppInactive,
        ),
        (
            "UPDATE accounts SET state = 'Suspended'",
            "UPDATE accounts SET state = 'Active'",
            "user@example.com",
            AuthError::AccountInactive,
        ),
        (
            "UPDATE app_grants SET state = 'Revoked'",
            "UPDATE app_grants SET state = 'Granted'",
            "user@example.com",
            AuthError::GrantInactive,
        ),
        (
            "UPDATE identities SET state = 'Disabled'",
            "UPDATE identities SET state = 'Verified'",
            "user@example.com",
            AuthError::IdentityDisabled,
        ),
        (
            "UPDATE credentials SET state = 'Revoked'",
            "UPDATE credentials SET state = 'Active'",
            "user@example.com",
            AuthError::CredentialInactive,
        ),
    ];
    for (change, restore, email, expected) in cases {
        sqlx::query(change).execute(&pool).await.expect("change access");
        let result = attempt(&pool, email, "legacy-pässword").await;
        assert_matches!(result, Err(Error::Auth(reason)) if reason == expected);
        sqlx::query(restore).execute(&pool).await.expect("restore access");
    }
    assert_eq!(stored_hash(&pool, credential).await, LEGACY, "denials must not upgrade a hash");
    let counts: (i64, i64) =
        sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
            .fetch_one(&pool)
            .await
            .expect("no authentication side effects");
    assert_eq!(counts, (0, 0));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn identity_bound_scope_overrides_global_and_never_uses_another_identity() {
    let (pool, schema) = seeded_database("selection").await;
    let global = insert_password(&pool, None, "Active", LEGACY).await.expect("global password");
    sqlx::query(
        "INSERT INTO identities (org_id, user_id, kind, value, state)
         VALUES ($1, $2, 'email', 'alias@example.com', 'Verified')",
    )
    .bind(ORG)
    .bind(USER)
    .execute(&pool)
    .await
    .expect("alias");
    assert_matches!(
        attempt(&pool, "user@example.com", "legacy-pässword").await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    assert_matches!(
        attempt(&pool, "alias@example.com", "password123").await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    attempt(&pool, "alias@example.com", "legacy-pässword").await.expect("account-wide fallback");
    assert!(stored_hash(&pool, global).await.starts_with("$argon2id$"));
    // Newer revoked history must not obscure the one active bound password.
    insert_password(&pool, Some(IDENTITY), "Revoked", "old").await.expect("history");
    attempt(&pool, "user@example.com", "password123").await.expect("active bound password");
    sqlx::query("UPDATE credentials SET state = 'Revoked' WHERE identity_id = $1")
        .bind(IDENTITY)
        .execute(&pool)
        .await
        .expect("revoke bound scope");
    assert_matches!(
        attempt(&pool, "user@example.com", "legacy-pässword").await,
        Err(Error::Auth(AuthError::CredentialInactive))
    );
    // Removing a bound identity deletes its credentials; it never makes them global.
    sqlx::query("DELETE FROM identities WHERE id = $1")
        .bind(IDENTITY)
        .execute(&pool)
        .await
        .expect("delete identity");
    let remaining: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM credentials")
        .fetch_all(&pool)
        .await
        .expect("remaining credentials");
    assert_eq!(remaining, [global]);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn password_slots_and_identity_ownership_are_database_constraints() {
    let (pool, schema) = seeded_database("constraints").await;
    for identity in [Some(IDENTITY), None] {
        if identity.is_none() {
            insert_password(&pool, identity, "Active", LEGACY).await.expect("first global");
        }
        let error = insert_password(&pool, identity, "Active", LEGACY)
            .await
            .expect_err("duplicate active password");
        assert_eq!(error.as_database_error().expect("db error").code().as_deref(), Some("23505"));
        insert_password(&pool, identity, "Revoked", "history").await.expect("revoked history");
    }
    let other: Uuid = sqlx::query_scalar("INSERT INTO users DEFAULT VALUES RETURNING id")
        .fetch_one(&pool)
        .await
        .expect("other user");
    let error = sqlx::query(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'password', 'Active', 'invalid')",
    )
    .bind(other)
    .bind(IDENTITY)
    .execute(&pool)
    .await
    .expect_err("foreign identity");
    assert_eq!(error.as_database_error().expect("db error").code().as_deref(), Some("23503"));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn concurrent_legacy_logins_upgrade_exactly_one_credential_once() {
    let (pool, schema) = seeded_database("bcrypt").await;
    let credential = make_legacy(&pool).await;
    let unrelated = insert_password(&pool, None, "Active", LEGACY).await.expect("global");
    assert_matches!(
        attempt(&pool, "user@example.com", "wrong").await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    assert_eq!(stored_hash(&pool, credential).await, LEGACY);
    sqlx::query("UPDATE accounts SET state = 'Suspended'").execute(&pool).await.expect("suspend");
    assert_matches!(
        attempt(&pool, "user@example.com", "legacy-pässword").await,
        Err(Error::Auth(AuthError::AccountInactive))
    );
    assert_eq!(stored_hash(&pool, credential).await, LEGACY);
    sqlx::query("UPDATE accounts SET state = 'Active'").execute(&pool).await.expect("activate");
    let (left, right) = tokio::join!(
        attempt(&pool, "user@example.com", "legacy-pässword"),
        attempt(&pool, "user@example.com", "legacy-pässword")
    );
    assert_ne!(left.expect("first login").session_id, right.expect("second login").session_id);
    let replacement = stored_hash(&pool, credential).await;
    assert!(replacement.starts_with("$argon2id$"));
    assert_eq!(stored_hash(&pool, unrelated).await, LEGACY, "only the verified row upgrades");
    let upgrades: Vec<Uuid> = sqlx::query_scalar(
        "SELECT subject_id FROM events WHERE event_type = 'PasswordHashUpgrade'",
    )
    .fetch_all(&pool)
    .await
    .expect("upgrades");
    assert_eq!(upgrades, [credential]);
    attempt(&pool, "user@example.com", "legacy-pässword").await.expect("subsequent Argon2 login");
    assert_eq!(stored_hash(&pool, credential).await, replacement);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("session count");
    assert_eq!(sessions, 3);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn failed_session_issue_rolls_back_hash_upgrade_and_its_audit_event() {
    let (pool, schema) = seeded_database("hashrollback").await;
    let credential = make_legacy(&pool).await;
    sqlx::query("ALTER TABLE sessions ADD CONSTRAINT test_no_sessions CHECK (false) NOT VALID")
        .execute(&pool)
        .await
        .expect("inject issue failure");
    assert_matches!(attempt(&pool, "user@example.com", "legacy-pässword").await, Err(Error::Db(_)));
    assert_eq!(stored_hash(&pool, credential).await, LEGACY);
    let events: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&pool)
        .await
        .expect("event count");
    assert_eq!(events, 0);
    cleanup(&pool, &schema).await;
}

/// Observe an actual lock wait rather than relying on task scheduling or sleeps.
pub async fn wait_for_login(pool: &PgPool, blocker: i32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
             )",
        )
        .bind(blocker)
        .fetch_one(pool)
        .await
        .expect("inspect lock wait");
        if waiting {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "login never waited on the writer");
        sqlx::query("SELECT pg_sleep(0.01)").execute(pool).await.expect("poll delay");
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn login_rechecks_credential_changes_after_lock_waits() {
    let (pool, schema) = seeded_database("passwordwait").await;
    sqlx::query(
        "INSERT INTO identities (org_id, user_id, kind, value, state)
         VALUES ($1, $2, 'email', 'alias@example.com', 'Verified')",
    )
    .bind(ORG)
    .bind(USER)
    .execute(&pool)
    .await
    .expect("other identity");
    for change in [
        "UPDATE credentials SET state = 'Revoked'",
        "UPDATE credentials SET secret_hash = 'unsupported-reset-hash'",
        "UPDATE credentials SET identity_id = (
             SELECT id FROM identities WHERE value = 'alias@example.com'
         )",
    ] {
        sqlx::query("UPDATE credentials SET state = 'Active', secret_hash = $1")
            .bind(LEGACY)
            .execute(&pool)
            .await
            .expect("restore legacy password");
        let mut tx = pool.begin().await.expect("credential writer");
        let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .expect("writer pid");
        sqlx::query(change).execute(&mut *tx).await.expect("hold changed credential");
        let (result, ()) =
            tokio::join!(attempt(&pool, "user@example.com", "legacy-pässword"), async {
                wait_for_login(&pool, blocker).await;
                tx.commit().await.expect("commit password change");
            });
        assert_matches!(result, Err(Error::Auth(_)), "{change}");
    }
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .expect("sessions");
    assert_eq!(sessions, 0, "neither stale password can issue a session");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn newly_bound_scope_is_visible_after_waiting_on_its_insertion() {
    let (pool, schema) = seeded_database("scopewait").await;
    // The login API must not inherit a stale-snapshot isolation default.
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
        .expect("pool with nonstandard isolation default");
    sqlx::query("UPDATE credentials SET identity_id = NULL")
        .execute(&pool)
        .await
        .expect("account-wide password");
    let mut tx = pool.begin().await.expect("bound password writer");
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("writer pid");
    // The FK checks hold key-share locks on the identity and user until commit.
    sqlx::query(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'password', 'Active', $3)",
    )
    .bind(USER)
    .bind(IDENTITY)
    .bind(LEGACY)
    .execute(&mut *tx)
    .await
    .expect("insert overriding bound password");
    let (result, ()) = tokio::join!(attempt(&pool, "user@example.com", "password123"), async {
        wait_for_login(&pool, blocker).await;
        tx.commit().await.expect("commit overriding scope");
    });
    assert_matches!(
        result,
        Err(Error::Auth(AuthError::InvalidCredentials)),
        "a pre-wait snapshot must not bypass the newly committed bound password"
    );
    attempt(&pool, "user@example.com", "legacy-pässword").await.expect("bound password");
    cleanup(&pool, &schema).await;
}

// Golden record from the source application's WebCrypto implementation: HMAC-SHA256
// under LEGACY_HMAC_PEPPER of "Zm9vYmFyYmF6cXV4cXV1eA:correct horse battery staple".
const LEGACY_HMAC: &str =
    "hmac_sha256$v1$Zm9vYmFyYmF6cXV4cXV1eA$jZ6tjullA7XPJ7AJp0cVvs_enz2DFNAjonGXZD-kN04";
const LEGACY_HMAC_PASSWORD: &str = "correct horse battery staple";
const LEGACY_HMAC_PEPPER: &[u8] = b"test-pepper-0123456789-abcdefghijklmnopqrstuv";

/// Process-wide, like the daemon's boot installs it; every test uses the same one.
fn with_legacy_pepper() {
    let _ =
        strongroom_core::auth::password::install_legacy_hmac_pepper(LEGACY_HMAC_PEPPER.to_vec());
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn legacy_hmac_records_log_in_and_are_upgraded_to_argon2id() {
    with_legacy_pepper();
    let (pool, schema) = seeded_database("legacyhmac").await;
    let credential: Uuid =
        sqlx::query_scalar("UPDATE credentials SET secret_hash = $1 RETURNING id")
            .bind(LEGACY_HMAC)
            .fetch_one(&pool)
            .await
            .expect("legacy hmac credential");
    let refused = attempt(&pool, "user@example.com", "not the password").await;
    assert_matches!(refused, Err(Error::Auth(AuthError::InvalidCredentials)));
    assert_eq!(stored_hash(&pool, credential).await, LEGACY_HMAC, "a refusal never upgrades");

    attempt(&pool, "user@example.com", LEGACY_HMAC_PASSWORD).await.expect("legacy login");
    let upgraded = stored_hash(&pool, credential).await;
    assert!(upgraded.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{upgraded}");
    let audited: Vec<Uuid> = sqlx::query_scalar(
        "SELECT subject_id FROM events WHERE event_type = 'PasswordHashUpgrade'",
    )
    .fetch_all(&pool)
    .await
    .expect("upgrade audit");
    assert_eq!(audited, [credential]);
    // The legacy record is gone: the same password now proves the Argon2id one.
    attempt(&pool, "user@example.com", LEGACY_HMAC_PASSWORD).await.expect("second login");
    assert_eq!(stored_hash(&pool, credential).await, upgraded);
    cleanup(&pool, &schema).await;
}

/// An HMAC check costs microseconds. Unpadded, refusing an account still on its
/// legacy record would be far faster than refusing an unknown identity (which
/// pays Argon2id dummy work), revealing both that it exists and that it never
/// logged in since the import.
#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn refusing_a_legacy_hmac_account_costs_as_much_as_an_unknown_identity() {
    with_legacy_pepper();
    let (pool, schema) = seeded_database("legacyhmaccost").await;
    sqlx::query("UPDATE credentials SET secret_hash = $1")
        .bind(LEGACY_HMAC)
        .execute(&pool)
        .await
        .expect("legacy hmac credential");
    // Warm up the inventory read and the worker pool before timing.
    let _ = timed_refusal(&pool, "missing@example.com").await;
    let (unknown, result) = timed_refusal(&pool, "missing@example.com").await;
    assert_matches!(result, Err(Error::Auth(AuthError::IdentityNotFound)));
    let (legacy, result) = timed_refusal(&pool, "user@example.com").await;
    assert_matches!(result, Err(Error::Auth(AuthError::InvalidCredentials)));
    assert!(legacy * 2 >= unknown, "legacy account refused in {legacy:?}, unknown in {unknown:?}");
    cleanup(&pool, &schema).await;
}
