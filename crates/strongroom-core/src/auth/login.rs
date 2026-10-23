//! Password login.

use std::fmt;

use jiff::Timestamp;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::auth::password::{
    inventory_refresh_due, observe_credential_cost, set_refusal_cost, verify_and_upgrade,
    verify_discarded, verify_dummy,
};
use crate::auth::session::SessionToken;
use crate::config::SessionTtl;
use crate::domain::identity::canonical;
use crate::error::{AuthError, Error};
use crate::machines::account::AccountState;
use crate::machines::app_grant::AppGrantState;
use crate::machines::credential::CredentialState;
use crate::machines::identity::IdentityState;
use crate::machines::session::SessionState;

/// Credentials presented for a password login, borrowed from the request.
#[derive(Clone, Copy)]
pub struct LoginRequest<'a> {
    pub org_id: Uuid,
    pub app_id: Uuid,
    pub identity_kind: &'a str,
    pub identity: &'a str,
    pub password: &'a str,
}

/// A freshly issued session.
#[derive(Debug)]
pub struct LoginResult {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub expires_at: Timestamp,
    pub token: SessionToken,
}

/// Everything a login decision needs, as read by `login_snapshot`/`login_context`.
#[derive(FromRow)]
struct LoginContext<'r> {
    user_id: Uuid,
    credential_id: Uuid,
    identity_id: Uuid,
    account_state: AccountState,
    app_grant_state: AppGrantState,
    identity_state: IdentityState,
    credential_state: CredentialState,
    credential_hash: &'r str,
    app_state: &'r str,
}

const LOGIN_CONTEXT_SQL: &str = "\
SELECT user_id, account_state, app_grant_state, identity_state,
       credential_state, credential_hash, app_state, credential_id, identity_id
FROM login_context($1, $2, $3, $4)";

/// Highest active bcrypt cost in store, which sizes refusal and padding work so
/// neither an unknown identity nor an upgraded one is recognizable by how long
/// an answer takes.
///
/// Public so a schema test can prove migration 008's index answers exactly this
/// text: a drifted expression or predicate would silently reintroduce a seq
/// scan on every refresh.
pub const BCRYPT_INVENTORY_SQL: &str = "\
SELECT max(substring(secret_hash from 5 for 2)::int)
FROM credentials
WHERE kind = 'password' AND state = 'Active'
  AND secret_hash ~ '^\\$2[aby]\\$[0-9]{2}\\$'";

/// Lock-free read of the same decision, used while the hash is verified.
const LOGIN_SNAPSHOT_SQL: &str = "\
SELECT user_id, account_state, app_grant_state, identity_state,
       credential_state, credential_hash, app_state, credential_id, identity_id
FROM login_snapshot($1, $2, $3, $4)";

/// Upgrade exactly the verified row, recording only non-secret audit data.
const UPGRADE_PASSWORD_SQL: &str = "\
WITH upgraded AS (
    UPDATE credentials SET secret_hash = $1, updated_at = clock_timestamp()
    WHERE id = $2 AND secret_hash = $3 AND state = 'Active'
    RETURNING id, user_id
), logged AS (
    INSERT INTO events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    SELECT $4, $5, 'user', user_id, 'credential', id, 'PasswordHashUpgrade', clock_timestamp()
    FROM upgraded
)
SELECT id FROM upgraded";

/// Inserts the session and its `Issue` event in one statement.
///
/// The expiry is computed and returned by the database, so the caller reports
/// exactly the stored microsecond value rather than an app-clock estimate.
const ISSUE_SESSION_SQL: &str = "\
WITH issued AS (
    INSERT INTO sessions
        (user_id, org_id, app_id, state, issued_at, expires_at, created_at, updated_at,
         token_digest, credential_id, identity_id)
    VALUES ($1, $2, $3, $4, clock_timestamp(),
            clock_timestamp() + ($5::bigint * interval '1 second'),
            clock_timestamp(), clock_timestamp(), $6, $7, $8)
    RETURNING id, org_id, app_id, user_id, expires_at
), logged AS (
    INSERT INTO events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Issue', clock_timestamp()
    FROM issued
)
SELECT id, expires_at FROM issued";

/// Verifies a password login and issues a session valid for `ttl`.
///
/// The hash is verified outside any transaction, so concurrent attempts on one
/// principal never serialize on row locks while a KDF runs. The locked context
/// is then re-read and must still select the same credential with the same
/// stored secret before anything is issued, with a single retry when a
/// concurrent login upgraded it. Bcrypt credentials are upgraded to
/// Argon2id in the same transaction as the session and audit events.
/// Hash work runs on a bounded blocking pool, never on the async executor.
/// Unknown or unusable contexts perform bounded dummy work; they retain an
/// internal refusal reason but can never issue a session. Every verification
/// costs about the most expensive stored class, refusals included.
/// The issued session records the credential and identity that authenticated
/// it, so revoking either ends it.
///
/// # Errors
///
/// [`Error::Auth`] when the identity is unknown, any layer (app, account, grant,
/// identity, credential) is inactive, or the password is wrong; [`Error::Db`] when a
/// query fails or a stored state is not one the machines declare.
pub async fn login_with_password(
    pool: &PgPool,
    request: LoginRequest<'_>,
    ttl: SessionTtl,
) -> Result<LoginResult, Error> {
    if let Some(result) = attempt_login(pool, request, ttl).await? {
        return Ok(result);
    }
    // The verified record changed under us, typically a concurrent login's own
    // upgrade. Verify the current record once more; never loop beyond that.
    attempt_login(pool, request, ttl)
        .await?
        .ok_or_else(|| Error::Auth(AuthError::InvalidCredentials))
}

/// Returns `None` when the verified credential no longer matches the stored one.
async fn attempt_login(
    pool: &PgPool,
    request: LoginRequest<'_>,
    ttl: SessionTtl,
) -> Result<Option<LoginResult>, Error> {
    // Stored values are canonical, so a submitted address must be too; an
    // uncanonicalizable value is simply an identity that cannot exist.
    // Size denial and padding work before verifying anything, so an upgraded
    // credential cannot answer faster than a refusal.
    refresh_refusal_cost(pool).await;
    let Ok(identity) = canonical(request.identity_kind, request.identity) else {
        return refuse(request.password, AuthError::IdentityNotFound).await;
    };
    let snapshot = sqlx::query(LOGIN_SNAPSHOT_SQL)
        .bind(request.org_id)
        .bind(request.app_id)
        .bind(request.identity_kind)
        .bind(&identity)
        .fetch_optional(pool)
        .await?;
    let Some(snapshot) = snapshot else {
        return refuse(request.password, AuthError::IdentityNotFound).await;
    };
    let context = match LoginContext::from_row(&snapshot) {
        Ok(context) => context,
        Err(error) => {
            // A corrupted stored state must not answer faster than a refusal.
            verify_dummy(request.password.to_owned()).await?;
            return Err(error.into());
        }
    };
    observe_credential_cost(context.credential_hash);
    if let Err(reason) = context.ensure_active() {
        // Pay this credential's own verification cost, then discard the result.
        verify_discarded(context.credential_hash.to_owned(), request.password.to_owned()).await?;
        return Err(reason.into());
    }
    let replacement =
        verify_and_upgrade(context.credential_hash.to_owned(), request.password.to_owned()).await?;

    // login_context deliberately refreshes its snapshot after locking the user.
    // Do not inherit a deployment's REPEATABLE READ transaction default.
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let row = sqlx::query(LOGIN_CONTEXT_SQL)
        .bind(request.org_id)
        .bind(request.app_id)
        .bind(request.identity_kind)
        .bind(&identity)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(row) = row else {
        return refuse_locked(tx, AuthError::IdentityNotFound).await;
    };
    let locked = match LoginContext::from_row(&row) {
        Ok(locked) => locked,
        Err(error) => {
            tx.rollback().await?;
            return Err(error.into());
        }
    };
    if let Err(reason) = locked.ensure_active() {
        return refuse_locked(tx, reason).await;
    }
    // Only the exact credential and secret that were verified may be used.
    if locked.credential_id != context.credential_id
        || locked.credential_hash != context.credential_hash
    {
        tx.rollback().await?;
        return Ok(None);
    }

    if let Some(replacement) = replacement {
        let upgraded: Option<Uuid> = sqlx::query_scalar(UPGRADE_PASSWORD_SQL)
            .bind(replacement)
            .bind(locked.credential_id)
            .bind(locked.credential_hash)
            .bind(request.org_id)
            .bind(request.app_id)
            .fetch_optional(&mut *tx)
            .await?;
        upgraded.ok_or(AuthError::InvalidCredentials)?;
    }

    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    let digest = token.digest();
    let (session_id, expires_at): (Uuid, jiff_sqlx::Timestamp) = sqlx::query_as(ISSUE_SESSION_SQL)
        .bind(locked.user_id)
        .bind(request.org_id)
        .bind(request.app_id)
        .bind(SessionState::Issued)
        .bind(ttl.as_secs())
        .bind(&digest.as_bytes()[..])
        .bind(locked.credential_id)
        .bind(locked.identity_id)
        .fetch_one(&mut *tx)
        .await?;

    tx.commit().await?;

    Ok(Some(LoginResult {
        session_id,
        user_id: locked.user_id,
        expires_at: expires_at.to_jiff(),
        token,
    }))
}

/// Refuses before any verification ran, paying bounded dummy work instead.
async fn refuse<T>(password: &str, reason: AuthError) -> Result<T, Error> {
    verify_dummy(password.to_owned()).await?;
    Err(reason.into())
}

/// Re-reads the most expensive stored verifier class, at most once per refresh
/// interval across the process.
///
/// The class only ever rises: a failed read keeps the last one and warns, never
/// falls back to cheaper work, and does not fail the login it was serving.
/// Between reads, the credentials the login path reads still raise it.
async fn refresh_refusal_cost(pool: &PgPool) {
    if !inventory_refresh_due() {
        return;
    }
    match sqlx::query_scalar::<_, Option<i32>>(BCRYPT_INVENTORY_SQL).fetch_one(pool).await {
        Ok(cost) => set_refusal_cost(cost.map(i32::unsigned_abs)),
        Err(error) => tracing::warn!(
            error = &error as &(dyn std::error::Error + 'static),
            "keeping the current password refusal cost: the stored inventory is unreadable",
        ),
    }
}

/// Refuses after verification, which already cost a full hash check.
async fn refuse_locked<T>(tx: Transaction<'_, Postgres>, reason: AuthError) -> Result<T, Error> {
    tx.rollback().await?;
    Err(reason.into())
}

impl LoginContext<'_> {
    /// Refuses the login unless every layer from app down to credential is usable.
    fn ensure_active(&self) -> Result<(), AuthError> {
        (self.app_state == "Active").ok_or(AuthError::AppInactive)?;
        (self.account_state == AccountState::Active).ok_or(AuthError::AccountInactive)?;
        (self.app_grant_state == AppGrantState::Granted).ok_or(AuthError::GrantInactive)?;
        (self.identity_state != IdentityState::Disabled).ok_or(AuthError::IdentityDisabled)?;
        (self.credential_state == CredentialState::Active).ok_or(AuthError::CredentialInactive)
    }
}

impl fmt::Debug for LoginContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginContext")
            .field("user_id", &self.user_id)
            .field("credential_id", &self.credential_id)
            .field("identity_id", &self.identity_id)
            .field("account_state", &self.account_state)
            .field("app_grant_state", &self.app_grant_state)
            .field("identity_state", &self.identity_state)
            .field("credential_state", &self.credential_state)
            .field("credential_hash", &"<redacted>")
            .field("app_state", &self.app_state)
            .finish()
    }
}

impl fmt::Debug for LoginRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("org_id", &self.org_id)
            .field("app_id", &self.app_id)
            .field("identity_kind", &self.identity_kind)
            .field("identity", &self.identity)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests;
