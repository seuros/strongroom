use super::*;
use std::fmt::Write;
use strongroom_core::auth::provision::{
    ProvisionError, ProvisionReceipt, ProvisionRequest, provision_password,
};

const FIXTURE: &str = include_str!("../fixtures/provision.toml");

async fn counts(pool: &PgPool) -> (i64, i64, i64, i64, i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM identities),
                (SELECT count(*) FROM credentials), (SELECT count(*) FROM provisioning_bindings),
                (SELECT count(*) FROM events), (SELECT count(*) FROM sessions)",
    )
    .fetch_one(pool)
    .await
    .expect("non-secret snapshot")
}

async fn import(pool: &PgPool, document: &str, apply: bool) -> ProvisionReceipt {
    let request = ProvisionRequest::from_toml(document).expect("request");
    provision_password(pool, &request, apply).await.expect("provision")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn preview_rolls_back_and_retries_preserve_upgraded_hashes_and_current_state() {
    let (pool, schema) = seeded_database("provisionretry").await;
    let before = counts(&pool).await;
    assert!(import(&pool, FIXTURE, false).await.created);
    assert_eq!(counts(&pool).await, before);
    let receipt = import(&pool, FIXTURE, true).await;
    assert!(receipt.created);
    assert_ne!(receipt.user_id, USER, "never link by email or an untrusted local ID");
    let login = login_with_password(
        &pool,
        LoginRequest {
            org_id: ORG,
            app_id: APP,
            identity_kind: "email",
            identity: "imported@example.test",
            password: "legacy-pässword",
        },
        SessionTtl::from_secs(3600).expect("ttl"),
    )
    .await
    .expect("imported bcrypt upgrades on successful login");
    assert_eq!(login.user_id, receipt.user_id);
    let hash: String = sqlx::query_scalar("SELECT secret_hash FROM credentials WHERE id = $1")
        .bind(receipt.credential_id)
        .fetch_one(&pool)
        .await
        .expect("current hash");
    assert!(hash.starts_with("$argon2id$"));
    sqlx::query("UPDATE accounts SET state = 'Disabled' WHERE user_id = $1")
        .bind(receipt.user_id)
        .execute(&pool)
        .await
        .expect("disable after import");
    let snapshot = counts(&pool).await;
    for apply in [false, true] {
        let retry = import(&pool, FIXTURE, apply).await;
        assert_eq!(retry, ProvisionReceipt { created: false, ..receipt });
        assert_eq!(counts(&pool).await, snapshot);
        let unchanged: bool = sqlx::query_scalar(
            "SELECT c.secret_hash = $2 AND a.state = 'Disabled'
             FROM credentials c JOIN accounts a ON a.user_id = c.user_id
             WHERE c.id = $1 AND a.org_id = $3",
        )
        .bind(receipt.credential_id)
        .bind(&hash)
        .bind(ORG)
        .fetch_one(&pool)
        .await
        .expect("retry cannot overwrite upgraded credentials or reenable accounts");
        assert!(unchanged);
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn conflicts_never_merge_and_org_scope_is_explicit() {
    let (pool, schema) = seeded_database("provisionconflict").await;
    let first = import(&pool, FIXTURE, true).await;
    let snapshot = counts(&pool).await;
    for (document, expected) in [
        (FIXTURE.replace("account_state = \"Active\"", "account_state = \"Disabled\""), 0),
        (FIXTURE.replace("user-42", "user-43"), 1),
        (
            FIXTURE
                .replace("user-42", "user-44")
                .replace("imported@example.test", "IMPORTED@Example.TEST"),
            1,
        ),
        (FIXTURE.replace("000000000001", "000000000099"), 2),
    ] {
        let request = ProvisionRequest::from_toml(&document).expect("request");
        let result = provision_password(&pool, &request, true).await;
        match expected {
            0 => assert_matches!(result, Err(ProvisionError::BindingConflict)),
            1 => assert_matches!(result, Err(ProvisionError::IdentityConflict)),
            _ => assert_matches!(result, Err(ProvisionError::InvalidScope)),
        }
        assert_eq!(counts(&pool).await, snapshot);
    }
    sqlx::raw_sql(
        "INSERT INTO orgs (id, name) VALUES ('00000000-0000-7000-8000-000000000011', 'Isolated');
         INSERT INTO apps (id, org_id, name) VALUES (
             '00000000-0000-7000-8000-000000000012',
             '00000000-0000-7000-8000-000000000011', 'Isolated app')",
    )
    .execute(&pool)
    .await
    .expect("second tenant");
    let document =
        FIXTURE.replace("000000000001", "000000000011").replace("000000000002", "000000000012");
    let other = import(&pool, &document, true).await;
    assert!(other.created);
    assert_ne!(other.user_id, first.user_id, "same email is not cross-org linking authority");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn concurrent_retries_create_once_and_audit_failure_rolls_back_every_write() {
    let (pool, schema) = seeded_database("provisionatomic").await;
    let request = ProvisionRequest::from_toml(FIXTURE).expect("request");
    let (left, right) = tokio::join!(
        provision_password(&pool, &request, true),
        provision_password(&pool, &request, true),
    );
    let (left, right) = (left.expect("first"), right.expect("retry"));
    assert_ne!(left.created, right.created);
    assert_eq!(left.user_id, right.user_id);
    assert_eq!(counts(&pool).await, (2, 2, 2, 1, 1, 0));
    sqlx::raw_sql(AssertSqlSafe(format!(
        "CREATE FUNCTION {schema}.fail_provision() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected audit failure'; END $$;
         CREATE TRIGGER fail_provision BEFORE INSERT ON {schema}.events
         FOR EACH ROW WHEN (NEW.event_type = 'Provision')
         EXECUTE FUNCTION {schema}.fail_provision()"
    )))
    .execute(&pool)
    .await
    .expect("audit failure injection");
    let document = FIXTURE.replace("user-42", "user-43").replace("imported@", "another@");
    let request = ProvisionRequest::from_toml(&document).expect("request");
    for apply in [false, true] {
        assert_matches!(
            provision_password(&pool, &request, apply).await,
            Err(ProvisionError::Database(_))
        );
        assert_eq!(counts(&pool).await, (2, 2, 2, 1, 1, 0));
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn different_bindings_racing_for_one_identity_never_leave_orphan_principals() {
    let (pool, schema) = seeded_database("provisioncollision").await;
    let first = ProvisionRequest::from_toml(FIXTURE).expect("first request");
    let other = ProvisionRequest::from_toml(&FIXTURE.replace("user-42", "user-43"))
        .expect("other binding, same identity");
    let (left, right) = tokio::join!(
        provision_password(&pool, &first, true),
        provision_password(&pool, &other, true),
    );
    match (left, right) {
        (Ok(receipt), Err(ProvisionError::IdentityConflict))
        | (Err(ProvisionError::IdentityConflict), Ok(receipt)) => assert!(receipt.created),
        _ => panic!("exactly one binding must win, without merging"),
    }
    assert_eq!(counts(&pool).await, (2, 2, 2, 1, 1, 0));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn initial_inactive_states_are_preserved_and_receipts_prevent_resurrection() {
    let (pool, schema) = seeded_database("provisionstates").await;
    let document = FIXTURE
        .replace("account_state = \"Active\"", "account_state = \"Suspended\"")
        .replace("grant_state = \"Granted\"", "grant_state = \"Revoked\"")
        .replace("identity_state = \"Verified\"", "identity_state = \"Disabled\"")
        .replace("credential_state = \"Active\"", "credential_state = \"Revoked\"");
    let receipt = import(&pool, &document, true).await;
    let states: (String, String, String, String) = sqlx::query_as(
        "SELECT a.state, g.state, i.state, c.state FROM users u
         JOIN accounts a ON a.user_id = u.id JOIN app_grants g ON g.user_id = u.id
         JOIN identities i ON i.user_id = u.id JOIN credentials c ON c.identity_id = i.id
         WHERE u.id = $1",
    )
    .bind(receipt.user_id)
    .fetch_one(&pool)
    .await
    .expect("states");
    assert_eq!(states, ("Suspended".into(), "Revoked".into(), "Disabled".into(), "Revoked".into()));
    for (sql, id) in [
        ("DELETE FROM users WHERE id = $1", receipt.user_id),
        ("DELETE FROM identities WHERE id = $1", receipt.identity_id),
        ("DELETE FROM credentials WHERE id = $1", receipt.credential_id),
    ] {
        let error = sqlx::query(sql).bind(id).execute(&pool).await.expect_err("receipt restricts");
        // PostgreSQL can report RESTRICT itself (23001), or the referencing
        // foreign-key violation (23503), depending on the cascade path.
        assert_matches!(
            error.as_database_error().expect("DB error").code().as_deref(),
            Some("23001" | "23503")
        );
    }
    assert!(!import(&pool, &document, true).await.created);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn version_six_upgrade_is_atomic_preserves_tokens_and_revokes_public_execution() {
    let (pool, schema) = database("provisionupgrade").await;
    let mut sql = migrations::render_schema(&schema);
    for migration in [
        include_str!("../../migrations/002_session_access.sql"),
        include_str!("../../migrations/003_password_credentials.sql"),
        include_str!("../../migrations/004_session_secrets.sql"),
        include_str!("../../migrations/005_login_app_lock.sql"),
    ] {
        sql.push_str(&migration.replace("{{schema}}", schema.as_str()));
    }
    write!(
        sql,
        "CREATE TABLE {schema}._strongroom_migrations (
             version bigint PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()
         ); INSERT INTO {schema}._strongroom_migrations (version) VALUES (1),(2),(3),(4),(5);
         CREATE FUNCTION {schema}.fail_v6() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected ledger failure'; END $$;
         CREATE TRIGGER fail_v6 BEFORE INSERT ON {schema}._strongroom_migrations
         FOR EACH ROW WHEN (NEW.version = 6) EXECUTE FUNCTION {schema}.fail_v6()"
    )
    .expect("fixture SQL");
    sqlx::raw_sql(AssertSqlSafe(sql)).execute(&pool).await.expect("genuine version five");
    seed(&pool).await;
    let token = preexisting_session(&pool).await;
    assert!(migrations::run(&pool, &schema).await.is_err());
    let absent: bool = sqlx::query_scalar("SELECT to_regclass('provisioning_bindings') IS NULL")
        .fetch_one(&pool)
        .await
        .expect("rolled back table");
    assert!(absent);
    sqlx::raw_sql(AssertSqlSafe(format!(
        "DROP TRIGGER fail_v6 ON {schema}._strongroom_migrations; DROP FUNCTION {schema}.fail_v6()"
    )))
    .execute(&pool)
    .await
    .expect("remove injection");
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade"),
        MigrationOutcome::Upgraded { from: 5, to: 8 }
    );
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("repeat"),
        MigrationOutcome::AlreadyPresent
    );
    // Pre-binding bearers are revoked by migration 008, not silently kept.
    assert_matches!(
        load_session(&pool, &token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    let public_execute: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pg_proc p,
             LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) acl
             WHERE p.oid = 'provision_password_identity(uuid,uuid,text,text,text,text,text,text,text,text,text,bytea)'::regprocedure
               AND acl.grantee = 0 AND acl.privilege_type = 'EXECUTE')",
    )
    .fetch_one(&pool)
    .await
    .expect("function ACL");
    assert!(!public_execute);
    cleanup(&pool, &schema).await;
}
