//! Operator recovery of a member's second factors and federated or passkey
//! logins, for trusted database operators (`strongroom-admin factors`).
//!
//! The writes reuse the member-facing semantics: a TOTP reset revokes what
//! `mfa::remove` revokes, and revoking a passkey or federated credential does
//! what `passkey::remove` and `oidc::unlink` do (its sessions end, a federated
//! identity is tombstoned so the subject can be linked again). Unlike the
//! member paths no step-up is asked for, and the last primary login may go:
//! the outcome says so. Every write locks the user row first, as the member
//! paths do, and logs its events in the same statement with actor `operator`.
//! `commit = false` runs the same statements and rolls them back.

use jiff::Timestamp;
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::session::SessionScope;
use crate::machines::credential::CredentialState;

/// Fixed refusal messages: never a secret, digest or subject.
#[derive(Debug, thiserror::Error)]
pub enum AdminFactorError {
    /// The user does not exist or has no account in the namespace's org.
    #[error("no user {0} in this namespace")]
    UnknownUser(Uuid),
    /// No passkey or federated credential of the user in the namespace's org.
    #[error("no passkey or federated credential {0} of this user in this namespace")]
    UnknownCredential(Uuid),
    /// The credential exists but is no longer active; nothing was written.
    #[error("credential {0} is already revoked")]
    AlreadyRevoked(Uuid),
    #[error("factor administration database operation failed")]
    Database(#[from] sqlx::Error),
}

/// A member's TOTP enrollment, at most one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpFactor {
    pub credential_id: Uuid,
    /// `Active`, or `Pending` for an enrollment never confirmed.
    pub state: CredentialState,
    pub created_at: Timestamp,
}

/// One passkey of the member in the namespace's org, revoked ones included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyFactor {
    pub credential_id: Uuid,
    /// Member-chosen text: quote it when printing.
    pub label: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    pub state: CredentialState,
    /// `Some(false)`: second factor only. `None`: residency unknown.
    pub discoverable: Option<bool>,
}

/// One live OIDC link: the identity, its federated credential and the issuer
/// half of the identity value. The subject is never returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcLink {
    pub identity_id: Uuid,
    pub credential_id: Uuid,
    pub issuer: String,
    pub created_at: Timestamp,
}

/// What `factors list` shows. Counts and IDs only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactorReport {
    pub user_id: Uuid,
    pub totp: Option<TotpFactor>,
    /// Unused recovery codes.
    pub recovery_codes: i64,
    /// End of an engaged second-factor lock, when one is in force.
    pub mfa_locked_until: Option<Timestamp>,
    /// Whether an active password signs the member in to this org.
    pub password: bool,
    pub passkeys: Vec<PasskeyFactor>,
    pub oidc_links: Vec<OidcLink>,
}

/// What `reset_mfa` changed, or would change on a preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaReset {
    pub user_id: Uuid,
    /// The TOTP credential revoked and the state it had.
    pub totp: Option<(Uuid, CredentialState)>,
    pub recovery_codes: i64,
    /// Outstanding login challenges invalidated.
    pub challenges: i64,
    /// Whether a second-factor failure window or lock was cleared.
    pub lock_cleared: bool,
    /// Active passkeys in the org that still answer the second-factor prompt.
    pub remaining_passkeys: i64,
}

impl MfaReset {
    /// Whether anything was (or would be) written, the audit event included.
    #[must_use]
    pub const fn changed(&self) -> bool {
        self.totp.is_some() || self.recovery_codes > 0 || self.challenges > 0 || self.lock_cleared
    }
}

/// The kind of login an operator revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokedLogin {
    /// A passkey and its member-chosen label.
    Passkey { label: String },
    /// A federated credential; its identity was tombstoned and the subject
    /// released for linking again.
    Federated { issuer: String },
}

/// What `revoke_credential` changed, or would change on a preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRevocation {
    pub user_id: Uuid,
    pub credential_id: Uuid,
    pub identity_id: Uuid,
    pub login: RevokedLogin,
    /// Live sessions issued by the credential, now revoked.
    pub sessions: i64,
    /// Recovery codes retired with the last second factor.
    pub recovery_codes: i64,
    /// No other verified primary login remains in the org.
    pub last_login: bool,
}

const MEMBER: &str = "\
SELECT u.id FROM users u JOIN accounts a ON a.user_id = u.id
WHERE u.id = $1 AND a.org_id = $2 FOR UPDATE OF u";

/// Locks the user row the member-facing credential changes lock, refusing a
/// user without an account in the namespace's org.
async fn lock_member(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    user: Uuid,
) -> Result<(), AdminFactorError> {
    sqlx::query_scalar::<_, Uuid>(MEMBER)
        .bind(user)
        .bind(scope.org_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AdminFactorError::UnknownUser(user))?;
    Ok(())
}

async fn finish(tx: Transaction<'_, Postgres>, commit: bool) -> Result<(), AdminFactorError> {
    if commit { tx.commit().await } else { tx.rollback().await }?;
    Ok(())
}

const IN_NAMESPACE: &str = "\
SELECT EXISTS (SELECT 1 FROM accounts WHERE user_id = $1 AND org_id = $2)";

const TOTP: &str = "\
SELECT id, state, created_at FROM credentials
WHERE user_id = $1 AND kind = 'totp' AND state IN ('Active', 'Pending')";

const SUMMARY: &str = "\
SELECT
    (SELECT count(*) FROM credentials
     WHERE user_id = $1 AND kind = 'recovery_code' AND state = 'Active'),
    (SELECT expires_at FROM mfa_login_locks
     WHERE user_id = $1 AND failures >= 10 AND expires_at > clock_timestamp()),
    EXISTS (SELECT 1 FROM credentials c JOIN identities i ON i.user_id = c.user_id
              AND (c.identity_id = i.id OR c.identity_id IS NULL)
            WHERE c.user_id = $1 AND i.org_id = $2 AND c.kind = 'password'
              AND c.state = 'Active' AND i.kind NOT IN ('oidc', 'webauthn'))";

const PASSKEYS: &str = "\
SELECT c.id, c.label, c.created_at, c.last_used_at, c.state, c.discoverable
FROM credentials c JOIN identities i ON i.id = c.identity_id
WHERE c.user_id = $1 AND i.org_id = $2 AND c.kind = 'webauthn'
ORDER BY c.created_at, c.id";

const OIDC_LINKS: &str = "\
SELECT i.id AS identity_id, c.id AS credential_id, split_part(i.value, '|', 1) AS issuer,
       i.created_at
FROM identities i JOIN credentials c ON c.identity_id = i.id AND c.user_id = i.user_id
WHERE i.user_id = $1 AND i.org_id = $2 AND i.kind = 'oidc' AND i.state = 'Verified'
  AND c.kind = 'federated' AND c.state = 'Active'
ORDER BY i.created_at, i.id";

#[derive(FromRow)]
struct PasskeyRow {
    id: Uuid,
    label: String,
    created_at: jiff_sqlx::Timestamp,
    last_used_at: Option<jiff_sqlx::Timestamp>,
    state: CredentialState,
    discoverable: Option<bool>,
}

#[derive(FromRow)]
struct OidcRow {
    identity_id: Uuid,
    credential_id: Uuid,
    issuer: String,
    created_at: jiff_sqlx::Timestamp,
}

/// The member's second factors and passkey or federated logins in the
/// namespace's org, read in one snapshot. TOTP and recovery codes belong to
/// the user, not to an org.
///
/// # Errors
///
/// [`AdminFactorError::UnknownUser`] outside the namespace, or a database error.
pub async fn list_factors(
    pool: &PgPool,
    scope: SessionScope,
    user: Uuid,
) -> Result<FactorReport, AdminFactorError> {
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY").await?;
    let member: bool =
        sqlx::query_scalar(IN_NAMESPACE).bind(user).bind(scope.org_id).fetch_one(&mut *tx).await?;
    if !member {
        return Err(AdminFactorError::UnknownUser(user));
    }
    let totp: Option<(Uuid, CredentialState, jiff_sqlx::Timestamp)> =
        sqlx::query_as(TOTP).bind(user).fetch_optional(&mut *tx).await?;
    let (recovery_codes, locked, password): (i64, Option<jiff_sqlx::Timestamp>, bool) =
        sqlx::query_as(SUMMARY).bind(user).bind(scope.org_id).fetch_one(&mut *tx).await?;
    let passkeys: Vec<PasskeyRow> =
        sqlx::query_as(PASSKEYS).bind(user).bind(scope.org_id).fetch_all(&mut *tx).await?;
    let links: Vec<OidcRow> =
        sqlx::query_as(OIDC_LINKS).bind(user).bind(scope.org_id).fetch_all(&mut *tx).await?;
    tx.rollback().await?;
    Ok(FactorReport {
        user_id: user,
        totp: totp.map(|(credential_id, state, created_at)| TotpFactor {
            credential_id,
            state,
            created_at: created_at.to_jiff(),
        }),
        recovery_codes,
        mfa_locked_until: locked.map(jiff_sqlx::Timestamp::to_jiff),
        password,
        passkeys: passkeys
            .into_iter()
            .map(|row| PasskeyFactor {
                credential_id: row.id,
                label: row.label,
                created_at: row.created_at.to_jiff(),
                last_used_at: row.last_used_at.map(jiff_sqlx::Timestamp::to_jiff),
                state: row.state,
                discoverable: row.discoverable,
            })
            .collect(),
        oidc_links: links
            .into_iter()
            .map(|row| OidcLink {
                identity_id: row.identity_id,
                credential_id: row.credential_id,
                issuer: row.issuer,
                created_at: row.created_at.to_jiff(),
            })
            .collect(),
    })
}

/// Revokes TOTP (active or pending) and every unused recovery code, ends the
/// login challenges waiting for a code and clears the failure lock; one
/// `MfaReset` event records it, unless nothing changed. Unlike the member's
/// own removal, recovery codes go even while a passkey remains.
const RESET: &str = "\
WITH revoked AS (
    UPDATE credentials SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $1 AND kind IN ('totp', 'recovery_code') AND state IN ('Active', 'Pending')
    RETURNING id, kind, old.state AS was
), challenges AS (
    UPDATE tokens SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $1 AND kind = 'mfa_challenge' AND state = 'Issued'
    RETURNING id
), unlocked AS (
    DELETE FROM mfa_login_locks WHERE user_id = $1 RETURNING user_id
), summary AS MATERIALIZED (
    SELECT (SELECT id FROM revoked WHERE kind = 'totp') AS totp_id,
           (SELECT was FROM revoked WHERE kind = 'totp') AS totp_state,
           (SELECT count(*) FROM revoked WHERE kind = 'recovery_code') AS codes,
           (SELECT count(*) FROM challenges) AS challenges,
           EXISTS (SELECT 1 FROM unlocked) AS unlocked
), logged AS (
    INSERT INTO events (org_id, app_id, actor_type, subject_type, subject_id, event_type, at,
                        user_id, meta)
    SELECT $2, $3, 'operator', 'user', $1, 'MfaReset', clock_timestamp(), $1,
           jsonb_build_object('totp_credential_id', totp_id, 'recovery_codes', codes,
                              'challenges', challenges, 'lock_cleared', unlocked,
                              'reason', 'operator')
    FROM summary WHERE totp_id IS NOT NULL OR codes > 0 OR challenges > 0 OR unlocked
)
SELECT totp_id, totp_state, codes, challenges, unlocked,
       (SELECT count(*) FROM credentials c JOIN identities i ON i.id = c.identity_id
        WHERE c.user_id = $1 AND c.kind = 'webauthn' AND c.state = 'Active'
          AND i.org_id = $2 AND i.state = 'Verified')
FROM summary";

type ResetRow = (Option<Uuid>, Option<CredentialState>, i64, i64, bool, i64);

/// The lost-phone reset: the next login no longer asks for TOTP.
///
/// Existing sessions stay, as with the member's own removal. Passkeys are
/// left alone and still answer the second-factor prompt; revoke them
/// separately.
///
/// # Errors
///
/// [`AdminFactorError::UnknownUser`] outside the namespace, or a database error.
pub async fn reset_mfa(
    pool: &PgPool,
    scope: SessionScope,
    user: Uuid,
    commit: bool,
) -> Result<MfaReset, AdminFactorError> {
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    lock_member(&mut tx, scope, user).await?;
    let (totp_id, totp_state, recovery_codes, challenges, lock_cleared, remaining_passkeys): ResetRow =
        sqlx::query_as(RESET)
            .bind(user)
            .bind(scope.org_id)
            .bind(scope.app_id)
            .fetch_one(&mut *tx)
            .await?;
    finish(tx, commit).await?;
    Ok(MfaReset {
        user_id: user,
        totp: totp_id.zip(totp_state),
        recovery_codes,
        challenges,
        lock_cleared,
        remaining_passkeys,
    })
}

const PROBE: &str = "\
SELECT c.state FROM credentials c JOIN identities i ON i.id = c.identity_id
WHERE c.id = $1 AND c.user_id = $2 AND i.user_id = $2 AND i.org_id = $3
  AND ((c.kind = 'webauthn' AND i.kind = 'webauthn') OR (c.kind = 'federated' AND i.kind = 'oidc'))";

/// `passkey::remove` and `oidc::unlink` in one statement, without their
/// last-login guard: `has_other_login` is only reported. Sessions issued by
/// the credential end; a federated identity is disabled and its value
/// replaced, releasing the subject; recovery codes go with the last second
/// factor, as when a member removes their last passkey.
const REVOKE: &str = "\
WITH target AS MATERIALIZED (
    SELECT c.id, c.kind, c.identity_id, c.label,
           CASE WHEN c.kind = 'federated' THEN split_part(i.value, '|', 1) END AS issuer,
           has_other_login($2, $3, c.id) AS other_login
    FROM credentials c JOIN identities i ON i.id = c.identity_id
    WHERE c.id = $1 AND c.user_id = $2 AND i.user_id = $2 AND i.org_id = $3
      AND c.state = 'Active'
      AND ((c.kind = 'webauthn' AND i.kind = 'webauthn') OR (c.kind = 'federated' AND i.kind = 'oidc'))
), revoked AS (
    UPDATE credentials c SET state = 'Revoked', updated_at = clock_timestamp()
    FROM target t WHERE c.id = t.id AND c.state = 'Active'
    RETURNING c.id, c.kind, c.identity_id
), retired AS (
    UPDATE identities i SET state = 'Disabled', value = 'unlinked:' || i.id::text,
        updated_at = clock_timestamp()
    FROM revoked r WHERE i.id = r.identity_id AND r.kind = 'federated'
), ended AS (
    UPDATE sessions s SET state = 'Revoked', updated_at = clock_timestamp()
    FROM revoked r WHERE s.credential_id = r.id AND s.state IN ('Issued', 'Rotated')
    RETURNING s.id, s.org_id, s.app_id, s.user_id, s.identity_id
), session_events AS (
    INSERT INTO events (org_id, app_id, actor_type, subject_type, subject_id, event_type, at,
                        user_id, identity_id, meta)
    SELECT org_id, app_id, 'operator', 'session', id, 'Revoke', clock_timestamp(),
           user_id, identity_id, '{\"reason\":\"operator\"}'::jsonb FROM ended
), recovery AS (
    UPDATE credentials SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $2 AND kind = 'recovery_code' AND state = 'Active'
      AND EXISTS (SELECT 1 FROM revoked WHERE kind = 'webauthn')
      AND NOT EXISTS (SELECT 1 FROM credentials WHERE user_id = $2 AND id <> $1
                      AND state = 'Active' AND kind IN ('totp', 'webauthn'))
    RETURNING id
), logged AS (
    INSERT INTO events (org_id, app_id, actor_type, subject_type, subject_id, event_type, at,
                        user_id, identity_id, meta)
    SELECT $3, $4, 'operator',
           CASE r.kind WHEN 'webauthn' THEN 'credential' ELSE 'identity' END,
           CASE r.kind WHEN 'webauthn' THEN r.id ELSE r.identity_id END,
           CASE r.kind WHEN 'webauthn' THEN 'PasskeyRemoved' ELSE 'OidcUnlinked' END,
           clock_timestamp(), $2, r.identity_id,
           jsonb_build_object('credential_id', r.id, 'sessions', (SELECT count(*) FROM ended),
                              'last_login', NOT t.other_login, 'reason', 'operator')
    FROM revoked r CROSS JOIN target t
)
SELECT r.identity_id, r.kind, t.label, t.issuer, t.other_login,
       (SELECT count(*) FROM ended), (SELECT count(*) FROM recovery)
FROM revoked r CROSS JOIN target t";

type RevokeRow = (Uuid, String, Option<String>, Option<String>, bool, i64, i64);

/// Revokes one passkey or federated credential of the member, even their last
/// primary login (an operator decision, reported as `last_login`).
///
/// # Errors
///
/// [`AdminFactorError::UnknownUser`] or [`AdminFactorError::UnknownCredential`]
/// outside the namespace or for another kind of credential,
/// [`AdminFactorError::AlreadyRevoked`], or a database error.
pub async fn revoke_credential(
    pool: &PgPool,
    scope: SessionScope,
    user: Uuid,
    credential: Uuid,
    commit: bool,
) -> Result<CredentialRevocation, AdminFactorError> {
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    lock_member(&mut tx, scope, user).await?;
    let state: CredentialState = sqlx::query_scalar(PROBE)
        .bind(credential)
        .bind(user)
        .bind(scope.org_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AdminFactorError::UnknownCredential(credential))?;
    if state != CredentialState::Active {
        return Err(AdminFactorError::AlreadyRevoked(credential));
    }
    let (identity_id, kind, label, issuer, other_login, sessions, recovery_codes): RevokeRow =
        sqlx::query_as(REVOKE)
            .bind(credential)
            .bind(user)
            .bind(scope.org_id)
            .bind(scope.app_id)
            .fetch_one(&mut *tx)
            .await?;
    finish(tx, commit).await?;
    let login = if kind == "webauthn" {
        RevokedLogin::Passkey { label: label.unwrap_or_default() }
    } else {
        RevokedLogin::Federated { issuer: issuer.unwrap_or_default() }
    };
    Ok(CredentialRevocation {
        user_id: user,
        credential_id: credential,
        identity_id,
        login,
        sessions,
        recovery_codes,
        last_login: !other_login,
    })
}
