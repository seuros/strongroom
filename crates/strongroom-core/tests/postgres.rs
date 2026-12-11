//! End-to-end session lifecycle against a real PostgreSQL 18.
//!
//! Ignored by default. Run against a disposable PostgreSQL 18 database
//! (native `uuidv7()`, no UUID extension required):
//!
//! ```sh
//! STRONGROOM_TEST_DATABASE_URL=postgres://... \
//!   cargo test -p strongroom-core --test postgres -- --ignored
//! ```
//!
//! Each run creates, then drops, its own uniquely named schema.

use std::assert_matches;
use std::fmt::Write as _;

use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use jiff::Timestamp;
use jiff_sqlx::ToSqlx;
use sqlx::{AssertSqlSafe, PgPool};
use strongroom_core::auth::login::{LoginRequest, LoginResult, login_with_password};
use strongroom_core::auth::session::{
    IssuedSession, Rotation, SessionToken, load_session, revoke_session, rotate_session,
};
use strongroom_core::config::{DatabaseConfig, SchemaName, SessionConfig, SessionTtl};
use strongroom_core::db::migrations::{self, MigrationOutcome};
use strongroom_core::db::pool;
use strongroom_core::machines::session::SessionState;
use strongroom_core::{AuthError, Error};
use uuid::Uuid;

const ORG: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001);
const APP: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0002);
const USER: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0003);
const IDENTITY: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0004);

/// Session policy for tests: one hour, a thirty-day family, and no rotation
/// throttle unless the test under way is about the throttle.
fn sessions() -> SessionConfig {
    SessionConfig {
        ttl: SessionTtl::from_secs(3600).expect("ttl"),
        max_lifetime: SessionTtl::from_secs(30 * 24 * 60 * 60).expect("max lifetime"),
        min_rotation_interval: 0,
    }
}

/// The successor of a rotation that had to succeed.
fn rotated(outcome: Rotation) -> IssuedSession {
    match outcome {
        Rotation::Issued(issued) => issued,
        other => panic!("expected a successor, got {other:?}"),
    }
}

#[path = "postgres/account_control.rs"]
mod account_control;
#[path = "postgres/admin_factors.rs"]
mod admin_factors;
#[path = "postgres/credential_migrations.rs"]
mod credential_migrations;
#[path = "postgres/delegation.rs"]
mod delegation;
#[path = "postgres/events.rs"]
mod events;
#[path = "postgres/login_locks.rs"]
mod login_locks;
#[path = "postgres/mfa.rs"]
mod mfa;
#[path = "postgres/migrations.rs"]
mod migration_tests;
#[path = "postgres/oidc.rs"]
mod oidc;
#[path = "postgres/passkey.rs"]
mod passkey;
#[path = "postgres/passwords.rs"]
mod passwords;
#[path = "postgres/personal_tokens.rs"]
mod personal_tokens;
#[path = "postgres/provision.rs"]
mod provision;
#[path = "postgres/prune.rs"]
mod prune_tests;
#[path = "postgres/recovery.rs"]
mod recovery;
#[path = "postgres/recovery_model.rs"]
mod recovery_model;
#[path = "postgres/registration.rs"]
mod registration;
#[path = "postgres/replace_password.rs"]
mod replace_password;
#[path = "postgres/session_access.rs"]
mod session_access;
#[path = "postgres/session_scope.rs"]
mod session_scope;

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn session_lifecycle() {
    let (pool, schema) = database("lifecycle").await;

    assert_eq!(migrations::run(&pool, &schema).await.expect("migrate"), MigrationOutcome::Applied);
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("rerun"),
        MigrationOutcome::AlreadyPresent
    );
    seed(&pool).await;

    for timestamp in
        ["1969-12-31T23:59:59.999999Z", "2000-01-01T00:00:00Z", "2026-10-20T14:30:00.123456+01:00"]
    {
        let expected: Timestamp = timestamp.parse().expect("timestamp");
        let actual: jiff_sqlx::Timestamp = sqlx::query_scalar("SELECT $1::timestamptz")
            .bind(expected.to_sqlx())
            .fetch_one(&pool)
            .await
            .expect("timestamp round trip");
        assert_eq!(actual.to_jiff(), expected);
    }

    let ttl = SessionTtl::from_secs(3600).expect("ttl");
    let request = |password| LoginRequest {
        org_id: ORG,
        app_id: APP,
        identity_kind: "email",
        identity: "user@example.com",
        password,
    };

    assert_matches!(
        login_with_password(&pool, request("wrong"), ttl).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    let login = login_with_password(&pool, request("password123"), ttl).await.expect("login");
    assert_eq!(login.user_id, USER);

    let session = load_session(&pool, &login.token).await.expect("load session");
    assert_eq!((session.org_id, session.app_id, session.state), (ORG, APP, SessionState::Issued));
    assert!(session.is_valid_at(Timestamp::now()));
    // The Rails adapter requires login and /me to report the same expiry, so
    // login must return the stored microsecond value, not an app-clock estimate.
    assert_eq!(login.expires_at, session.expires_at);
    assert_eq!(login.expires_at.subsec_nanosecond() % 1000, 0, "{}", login.expires_at);

    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_digest FROM sessions WHERE id = $1")
        .bind(login.session_id)
        .fetch_one(&pool)
        .await
        .expect("stored digest");
    assert_eq!(stored.as_slice(), &login.token.digest().as_bytes()[..]);
    assert!(login.session_id.to_string().parse::<SessionToken>().is_err());
    let rotated = rotated(rotate_session(&pool, &login.token, sessions()).await.expect("rotate"));
    assert_ne!(rotated.session.session_id, login.session_id);
    let retired: SessionState = sqlx::query_scalar("SELECT state FROM sessions WHERE id = $1")
        .bind(login.session_id)
        .fetch_one(&pool)
        .await
        .expect("inspect retired lifecycle");
    assert_eq!(retired, SessionState::Rotated);
    assert_matches!(
        load_session(&pool, &login.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    // The successor inherits the family and its root, so its expiry is bounded
    // by the login that started it, not by each rotation.
    let family: (Uuid, bool) = sqlx::query_as(
        "SELECT family_id, root_issued_at = (SELECT root_issued_at FROM sessions WHERE id = $2)
         FROM sessions WHERE id = $1",
    )
    .bind(rotated.session.session_id)
    .bind(login.session_id)
    .fetch_one(&pool)
    .await
    .expect("successor family");
    let parent_family: Uuid = sqlx::query_scalar("SELECT family_id FROM sessions WHERE id = $1")
        .bind(login.session_id)
        .fetch_one(&pool)
        .await
        .expect("login family");
    assert_eq!(family, (parent_family, true));

    // Logging out ends the family, so the retired parent cannot be revoked
    // again afterwards and nothing of this login stays live.
    assert!(revoke_session(&pool, &rotated.token).await.expect("revoke"));
    assert!(!revoke_session(&pool, &rotated.token).await.expect("revoke twice"));
    let states: Vec<SessionState> =
        sqlx::query_scalar("SELECT state FROM sessions ORDER BY issued_at")
            .fetch_all(&pool)
            .await
            .expect("inspect revoked lifecycle");
    assert_eq!(states, [SessionState::Revoked, SessionState::Revoked]);
    let unknown = SessionToken::generate().expect("unknown token");
    assert_matches!(
        load_session(&pool, &unknown).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );

    let events: Vec<String> = sqlx::query_scalar("SELECT event_type FROM events ORDER BY at, id")
        .fetch_all(&pool)
        .await
        .expect("events");
    assert_eq!(events, ["Issue", "Rotate", "Revoke", "Revoke"]);

    cleanup(&pool, &schema).await;
}

async fn database(label: &str) -> (PgPool, SchemaName) {
    let url =
        std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("STRONGROOM_TEST_DATABASE_URL is set");
    let nonce = Timestamp::now().as_nanosecond();
    let schema = SchemaName::new(format!("strongroom_it_{label}_{nonce}")).expect("schema name");
    // Tag the connections, so a test can tell its own backends from its neighbours'.
    let separator = if url.contains('?') { '&' } else { '?' };
    let url = format!("{url}{separator}application_name={schema}");
    let config = DatabaseConfig::new(url, schema.clone(), 4);
    let pool = pool::connect(&config).await.expect("connect");
    (pool, schema)
}

async fn cleanup(pool: &PgPool, schema: &SchemaName) {
    sqlx::raw_sql(AssertSqlSafe(format!("DROP SCHEMA {schema} CASCADE")))
        .execute(pool)
        .await
        .expect("drop schema");
    pool.close().await;
}

/// Upgrade files 002 onward, in order.
const UPGRADE_SQL: [&str; 16] = [
    include_str!("../migrations/002_session_access.sql"),
    include_str!("../migrations/003_password_credentials.sql"),
    include_str!("../migrations/004_session_secrets.sql"),
    include_str!("../migrations/005_login_app_lock.sql"),
    include_str!("../migrations/006_provisioning.sql"),
    include_str!("../migrations/007_login_hardening.sql"),
    include_str!("../migrations/008_session_binding.sql"),
    include_str!("../migrations/009_password_replacement.sql"),
    include_str!("../migrations/010_registration.sql"),
    include_str!("../migrations/011_recovery.sql"),
    include_str!("../migrations/012_account_control.sql"),
    include_str!("../migrations/013_delegated_grants.sql"),
    include_str!("../migrations/014_mfa.sql"),
    include_str!("../migrations/015_oidc.sql"),
    include_str!("../migrations/016_webauthn.sql"),
    include_str!("../migrations/017_session_factor.sql"),
];

/// A genuine schema at `version`, built from the migration files themselves
/// rather than through the migrator, with the ledger that version records.
async fn genuine_version(pool: &PgPool, schema: &SchemaName, version: usize) {
    let mut sql = migrations::render_schema(schema);
    for migration in &UPGRADE_SQL[..version - 1] {
        sql.push_str(&migration.replace("{{schema}}", schema.as_str()));
    }
    let ledger: Vec<String> = (1..=version).map(|version| format!("({version})")).collect();
    write!(
        sql,
        "CREATE TABLE {schema}._strongroom_migrations (
             version bigint PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now()
         ); INSERT INTO {schema}._strongroom_migrations (version) VALUES {}",
        ledger.join(",")
    )
    .expect("write ledger SQL");
    sqlx::raw_sql(AssertSqlSafe(sql)).execute(pool).await.expect("genuine older schema");
}

/// Whether PUBLIC may execute the function with this signature.
async fn publicly_executable(pool: &PgPool, signature: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pg_proc p,
             LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) acl
             WHERE p.oid = $1::regprocedure
               AND acl.grantee = 0 AND acl.privilege_type = 'EXECUTE')",
    )
    .bind(signature)
    .fetch_one(pool)
    .await
    .expect("function ACL")
}

async fn seeded_database(label: &str) -> (PgPool, SchemaName) {
    let (pool, schema) = database(label).await;
    migrations::run(&pool, &schema).await.expect("migrate");
    seed(&pool).await;
    (pool, schema)
}

async fn issue(pool: &PgPool) -> LoginResult {
    login_with_password(
        pool,
        LoginRequest {
            org_id: ORG,
            app_id: APP,
            identity_kind: "email",
            identity: "user@example.com",
            password: "password123",
        },
        SessionTtl::from_secs(3600).expect("ttl"),
    )
    .await
    .expect("login")
}

/// Inserts an issued session directly, for schemas older than the login API,
/// which needs the newest `login_snapshot`/`login_context` entry points.
async fn preexisting_session(pool: &PgPool) -> SessionToken {
    let token = SessionToken::generate().expect("session token");
    sqlx::query(
        "INSERT INTO sessions (user_id, org_id, app_id, state, token_digest, expires_at)
         VALUES ($1, $2, $3, 'Issued', $4, clock_timestamp() + interval '1 hour')",
    )
    .bind(USER)
    .bind(ORG)
    .bind(APP)
    .bind(&token.digest().as_bytes()[..])
    .execute(pool)
    .await
    .expect("pre-upgrade session");
    token
}

/// A session bound the way logins bind them since version 8, inserted directly
/// for schemas older than the current login statements.
async fn preexisting_bound_session(
    pool: &PgPool,
    user: Uuid,
    identity: Uuid,
    credential: Uuid,
) -> SessionToken {
    let token = SessionToken::generate().expect("session token");
    sqlx::query(
        "INSERT INTO sessions
             (user_id, org_id, app_id, state, token_digest, credential_id, identity_id, expires_at)
         VALUES ($1, $2, $3, 'Issued', $4, $5, $6, clock_timestamp() + interval '1 hour')",
    )
    .bind(user)
    .bind(ORG)
    .bind(APP)
    .bind(&token.digest().as_bytes()[..])
    .bind(credential)
    .bind(identity)
    .execute(pool)
    .await
    .expect("bound pre-upgrade session");
    token
}

/// The credential and identity `seed` created, which a session must name.
async fn seeded_binding(pool: &PgPool) -> (Uuid, Uuid) {
    sqlx::query_as("SELECT id, identity_id FROM credentials WHERE kind = 'password'")
        .fetch_one(pool)
        .await
        .expect("seeded credential binding")
}

/// Current-policy Argon2id record for the seed password, hashed once per run.
static SEED_HASH: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| argon_hash("password123", Params::DEFAULT));

/// A record below current policy, which a successful login must replace.
fn weak_argon(password: &str) -> String {
    argon_hash(password, Params::new(8, 1, 1, None).expect("argon2 params"))
}

fn argon_hash(password: &str, params: Params) -> String {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), b"strongroom-seed-salt")
        .expect("hash")
        .to_string()
}

/// Seeds one org, app, user and password credential with a current-policy Argon2id hash.
async fn seed(pool: &PgPool) {
    let hash = SEED_HASH.clone();

    sqlx::query("INSERT INTO orgs (id, name) VALUES ($1, 'Acme Org')")
        .bind(ORG)
        .execute(pool)
        .await
        .expect("org");
    sqlx::query("INSERT INTO apps (id, org_id, name, state) VALUES ($1, $2, 'Acme App', 'Active')")
        .bind(APP)
        .bind(ORG)
        .execute(pool)
        .await
        .expect("app");
    sqlx::query("INSERT INTO users (id) VALUES ($1)").bind(USER).execute(pool).await.expect("user");
    sqlx::query("INSERT INTO accounts (user_id, org_id, state) VALUES ($1, $2, 'Active')")
        .bind(USER)
        .bind(ORG)
        .execute(pool)
        .await
        .expect("account");
    sqlx::query("INSERT INTO app_grants (user_id, app_id, state) VALUES ($1, $2, 'Granted')")
        .bind(USER)
        .bind(APP)
        .execute(pool)
        .await
        .expect("grant");
    sqlx::query(
        "INSERT INTO identities (id, org_id, user_id, kind, value, state)
         VALUES ($1, $2, $3, 'email', 'user@example.com', 'Verified')",
    )
    .bind(IDENTITY)
    .bind(ORG)
    .bind(USER)
    .execute(pool)
    .await
    .expect("identity");
    sqlx::query(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'password', 'Active', $3)",
    )
    .bind(USER)
    .bind(IDENTITY)
    .bind(hash)
    .execute(pool)
    .await
    .expect("credential");
}
