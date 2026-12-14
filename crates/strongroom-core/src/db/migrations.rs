//! Transactional schema bootstrap and ordered upgrades.
//!
//! A transaction-scoped advisory lock serializes concurrent daemon starts. Legacy
//! schemas are adopted at version 1 only after their baseline objects are checked.

use sqlx::{AssertSqlSafe, PgPool, Postgres, Transaction};

use crate::config::SchemaName;

/// Init migration with `{{schema}}` placeholders.
pub const INIT_SCHEMA_SQL: &str = include_str!("../../migrations/001_init.sql");

const SESSION_ACCESS_SQL: &str = include_str!("../../migrations/002_session_access.sql");
const PASSWORD_CREDENTIALS_SQL: &str =
    include_str!("../../migrations/003_password_credentials.sql");
const SESSION_SECRETS_SQL: &str = include_str!("../../migrations/004_session_secrets.sql");
const LOGIN_APP_LOCK_SQL: &str = include_str!("../../migrations/005_login_app_lock.sql");
const PROVISIONING_SQL: &str = include_str!("../../migrations/006_provisioning.sql");
const LOGIN_HARDENING_SQL: &str = include_str!("../../migrations/007_login_hardening.sql");
const SESSION_BINDING_SQL: &str = include_str!("../../migrations/008_session_binding.sql");
const PASSWORD_REPLACEMENT_SQL: &str =
    include_str!("../../migrations/009_password_replacement.sql");
const REGISTRATION_SQL: &str = include_str!("../../migrations/010_registration.sql");
const RECOVERY_SQL: &str = include_str!("../../migrations/011_recovery.sql");
const ACCOUNT_CONTROL_SQL: &str = include_str!("../../migrations/012_account_control.sql");
const DELEGATED_GRANTS_SQL: &str = include_str!("../../migrations/013_delegated_grants.sql");
const MFA_SQL: &str = include_str!("../../migrations/014_mfa.sql");
const OIDC_SQL: &str = include_str!("../../migrations/015_oidc.sql");
const WEBAUTHN_SQL: &str = include_str!("../../migrations/016_webauthn.sql");
const SESSION_FACTOR_SQL: &str = include_str!("../../migrations/017_session_factor.sql");
const PASSWORDLESS_REGISTRATION_SQL: &str =
    include_str!("../../migrations/018_passwordless_registration.sql");
const USERNAME_REGISTRATION_SQL: &str =
    include_str!("../../migrations/019_username_registration.sql");
const CLIENT_METADATA_DOCUMENTS_SQL: &str =
    include_str!("../../migrations/020_client_metadata_documents.sql");
const TOKEN_REVOCATION_SQL: &str = include_str!("../../migrations/021_token_revocation.sql");
const SESSION_FAMILIES_SQL: &str = include_str!("../../migrations/022_session_families.sql");
const ACCOUNT_CLOSURE_SQL: &str = include_str!("../../migrations/023_account_closure.sql");
const USERNAME_CHANGE_SQL: &str = include_str!("../../migrations/024_username_change.sql");
const REFRESH_RETRY_SQL: &str = include_str!("../../migrations/025_refresh_retry.sql");
const GRANT_REVOCATION_SQL: &str = include_str!("../../migrations/026_grant_revocation.sql");
const UPGRADES: [(i64, &str); 25] = [
    (2, SESSION_ACCESS_SQL),
    (3, PASSWORD_CREDENTIALS_SQL),
    (4, SESSION_SECRETS_SQL),
    (5, LOGIN_APP_LOCK_SQL),
    (6, PROVISIONING_SQL),
    (7, LOGIN_HARDENING_SQL),
    (8, SESSION_BINDING_SQL),
    (9, PASSWORD_REPLACEMENT_SQL),
    (10, REGISTRATION_SQL),
    (11, RECOVERY_SQL),
    (12, ACCOUNT_CONTROL_SQL),
    (13, DELEGATED_GRANTS_SQL),
    (14, MFA_SQL),
    (15, OIDC_SQL),
    (16, WEBAUTHN_SQL),
    (17, SESSION_FACTOR_SQL),
    (18, PASSWORDLESS_REGISTRATION_SQL),
    (19, USERNAME_REGISTRATION_SQL),
    (20, CLIENT_METADATA_DOCUMENTS_SQL),
    (21, TOKEN_REVOCATION_SQL),
    (22, SESSION_FAMILIES_SQL),
    (23, ACCOUNT_CLOSURE_SQL),
    (24, USERNAME_CHANGE_SQL),
    (25, REFRESH_RETRY_SQL),
    (26, GRANT_REVOCATION_SQL),
];
const SCHEMA_PLACEHOLDER: &str = "{{schema}}";
/// Longest wait for one table lock once the migration holds its advisory lock.
///
/// A migration that waits for a busy table queues every later query on that
/// table behind it, logins included: give up instead and let the operator retry.
pub const TABLE_LOCK_TIMEOUT: &str = "3s";

/// The schema version this build serves: the newest migration in `migrations/`.
/// The daemon refuses any other version, so there is no second copy of it.
pub const LATEST_VERSION: i64 = UPGRADES[UPGRADES.len() - 1].0;
const SCHEMA_EXISTS_SQL: &str =
    "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = $1)";

/// This is a structural baseline check, not permission to adopt an arbitrary schema.
const BASELINE_EXISTS_SQL: &str = "\
SELECT
    (SELECT bool_and(to_regclass(format('%I.%I', $1::text, name)) IS NOT NULL)
     FROM unnest(ARRAY['orgs', 'users', 'accounts', 'apps', 'app_grants', 'identities',
                       'credentials', 'sessions', 'tokens', 'events']) AS name)
    AND to_regprocedure(format('%I.login_context(uuid,uuid,text,text)', $1::text)) IS NOT NULL
    AND to_regprocedure(format('%I.session_context(uuid)', $1::text)) IS NOT NULL
    AND to_regprocedure(format('%I.rotate_session(uuid,bigint)', $1::text)) IS NOT NULL";

/// What [`run`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationOutcome {
    /// The schema was created and brought to the latest version.
    Applied,
    /// An existing schema was upgraded without recreating its data.
    Upgraded { from: i64, to: i64 },
    /// The schema was already at the latest version.
    AlreadyPresent,
}

/// Renders [`INIT_SCHEMA_SQL`] for `schema`.
#[must_use]
pub fn render_schema(schema: &SchemaName) -> String {
    INIT_SCHEMA_SQL.replace(SCHEMA_PLACEHOLDER, schema.as_str())
}

/// Bootstraps or upgrades `schema` atomically, recording applied versions.
///
/// # Errors
///
/// Returns [`sqlx::Error`] on SQL failure, an unrecognized legacy schema, or an
/// invalid/unsupported version history. No changes are committed on failure.
pub async fn run(pool: &PgPool, schema: &SchemaName) -> Result<MigrationOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("strongroom:migrations:{schema}"))
        .execute(&mut *tx)
        .await?;
    // After the advisory lock: another migrator may take the connection's own
    // (maintenance) bound to finish, but no table lock may queue traffic long.
    execute(&mut tx, format!("SET LOCAL lock_timeout = '{TABLE_LOCK_TIMEOUT}'")).await?;
    let exists: bool =
        sqlx::query_scalar(SCHEMA_EXISTS_SQL).bind(schema.as_str()).fetch_one(&mut *tx).await?;
    if !exists {
        execute(&mut tx, render_schema(schema)).await?;
    }
    let ledger = format!("{schema}._strongroom_migrations");
    let tracked: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(&ledger)
        .fetch_one(&mut *tx)
        .await?;
    if !tracked {
        let baseline: bool = sqlx::query_scalar(BASELINE_EXISTS_SQL)
            .bind(schema.as_str())
            .fetch_one(&mut *tx)
            .await?;
        if !baseline {
            return Err(sqlx::Error::Protocol("unrecognized Strongroom baseline schema".into()));
        }
        execute(
            &mut tx,
            format!(
                "CREATE TABLE {ledger} (
                    version bigint PRIMARY KEY,
                    applied_at timestamptz NOT NULL DEFAULT now()
                 );
                 INSERT INTO {ledger} (version) VALUES (1)"
            ),
        )
        .await?;
    }
    let versions: Vec<i64> =
        sqlx::query_scalar(AssertSqlSafe(format!("SELECT version FROM {ledger} ORDER BY version")))
            .fetch_all(&mut *tx)
            .await?;
    let from = validate_versions(&versions)?;
    for (version, sql) in UPGRADES {
        if from < version {
            execute(&mut tx, sql.replace(SCHEMA_PLACEHOLDER, schema.as_str())).await?;
            execute(&mut tx, format!("INSERT INTO {ledger} (version) VALUES ({version})")).await?;
        }
    }
    tx.commit().await?;
    Ok(if !exists {
        MigrationOutcome::Applied
    } else if from < LATEST_VERSION {
        MigrationOutcome::Upgraded { from, to: LATEST_VERSION }
    } else {
        MigrationOutcome::AlreadyPresent
    })
}

fn validate_versions(versions: &[i64]) -> Result<i64, sqlx::Error> {
    let latest = versions.last().copied().unwrap_or(0);
    if !(1..=LATEST_VERSION).contains(&latest) || !versions.iter().copied().eq(1..=latest) {
        return Err(sqlx::Error::Protocol(
            "invalid or unsupported Strongroom migration history".into(),
        ));
    }
    Ok(latest)
}

async fn execute(tx: &mut Transaction<'_, Postgres>, sql: String) -> Result<(), sqlx::Error> {
    // SchemaName only admits plain lowercase identifiers. SQL templates are
    // compiled into this crate; no user-provided SQL is interpolated.
    sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut **tx).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
