//! Session lookup, rotation and revocation.

use std::str::FromStr;
use std::time::Duration;

use jiff::Timestamp;
use sqlx::postgres::PgRow;
use sqlx::{FromRow, PgPool, Row as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::secret::{Kind, Secret};
use crate::config::{SessionConfig, UnverifiedGrace};
use crate::error::{AuthError, Error};
use crate::machines::session::SessionState;

const SESSION: Kind = Kind { prefix: "sr1_", domain: b"strongroom:session:v1:" };

/// A random bearer secret, independent of the public session record ID.
///
/// It deliberately has no `Display`, serialization, `Copy` or `Clone` support.
pub struct SessionToken {
    secret: Secret,
}

/// A storage-only digest, never a bearer credential.
///
/// Debug output is redacted; expose bytes only at the database boundary.
#[derive(PartialEq, Eq)]
pub struct SessionTokenDigest([u8; 32]);

/// A token failure containing no submitted secret or underlying random data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SessionTokenError {
    #[error("invalid session token")]
    Invalid,
    #[error("session token generation failed")]
    Randomness,
}

impl SessionToken {
    /// Exact v1 wire length: a four-byte prefix plus 43 base64url characters.
    pub const WIRE_LEN: usize = SESSION.wire_len();

    /// Generates a fresh 256-bit secret using OS cryptographic randomness.
    ///
    /// # Errors
    ///
    /// Returns [`SessionTokenError::Randomness`] if the OS random source fails.
    pub fn generate() -> Result<Self, SessionTokenError> {
        Self::generate_with(getrandom::fill)
    }

    fn generate_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, SessionTokenError> {
        Secret::generate_with(fill)
            .map(|secret| Self { secret })
            .map_err(|_| SessionTokenError::Randomness)
    }

    /// Explicitly exposes the wire credential for delivery to a client.
    ///
    /// The returned owned buffer is zeroized on drop. Copies made by transports
    /// are not guaranteed erased and must never be logged.
    #[must_use]
    pub fn expose(&self) -> Zeroizing<String> {
        self.secret.expose(&SESSION)
    }

    /// Computes a domain-separated digest without exposing the bearer secret.
    #[must_use]
    pub fn digest(&self) -> SessionTokenDigest {
        SessionTokenDigest(self.secret.digest(&SESSION))
    }
}

impl FromStr for SessionToken {
    type Err = SessionTokenError;

    /// Never trims, and never accepts a UUID credential.
    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        Secret::parse(&SESSION, wire)
            .map(|secret| Self { secret })
            .ok_or(SessionTokenError::Invalid)
    }
}

impl SessionTokenDigest {
    /// Exposes the digest for a bound database parameter, never client delivery.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

crate::redacted::redacted_debug!(SessionToken);
crate::redacted::redacted_debug!(SessionTokenDigest);

/// A session as stored, decoded straight from the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromRow)]
pub struct SessionInfo {
    pub session_id: Uuid,
    pub org_id: Uuid,
    pub app_id: Uuid,
    pub user_id: Uuid,
    #[sqlx(try_from = "jiff_sqlx::Timestamp")]
    pub expires_at: Timestamp,
    pub state: SessionState,
    /// Whether the identity the session was issued for is verified. An
    /// unverified one authenticates only inside its namespace's grace period.
    pub identity_verified: bool,
    /// The device the sign-in was linked to, if the application declared one.
    pub device_id: Option<Uuid>,
}

/// A committed successor session and its newly generated bearer secret.
#[derive(Debug)]
pub struct IssuedSession {
    pub session: SessionInfo,
    pub token: SessionToken,
}

/// What a rotation attempt did.
#[derive(Debug)]
pub enum Rotation {
    /// The presented session was retired and this successor issued.
    Issued(IssuedSession),
    /// The presented session rotated too recently; retry after this delay.
    /// Nothing was mutated, so the presented token still authenticates.
    TooSoon(Duration),
    /// Not authenticated: the token is unknown, retired, expired, past its
    /// family's absolute lifetime, or its access is no longer permitted.
    /// Presenting an already-rotated token also ends its family.
    Denied,
}

/// Trusted adapter audience and what it requires of an identity. A namespace
/// name or table is not an authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionScope {
    pub org_id: Uuid,
    pub app_id: Uuid,
    /// How long an unverified identity still authenticates after its creation.
    pub unverified_grace: UnverifiedGrace,
}

const LOAD_SESSION_SQL: &str = "\
SELECT c.session_id, c.org_id, c.app_id, c.user_id, c.expires_at, c.state, c.identity_verified,
       s.device_id
FROM session_context($1, $2) c JOIN sessions s ON s.id = c.session_id";

const ROTATE_SESSION_SQL: &str = "\
SELECT outcome, session_id, org_id, app_id, user_id, expires_at, retry_after, identity_verified,
       (SELECT d.device_id FROM sessions d WHERE d.token_digest = $1) AS device_id
FROM rotate_session($1, $2, $3, $4, $5, $6)";

/// Revokes the presented token's whole family, with one event per session.
const REVOKE_SESSION_SQL: &str = "SELECT revoke_session($1)";

const LOAD_SCOPED_SQL: &str = "\
SELECT c.session_id, c.org_id, c.app_id, c.user_id, c.expires_at, c.state, c.identity_verified,
       s.device_id
FROM session_context($1, $2) c JOIN sessions s ON s.id = c.session_id
WHERE c.org_id = $3 AND c.app_id = $4";

// Materialization gates the mutating function. FOR UPDATE rechecks scope after
// waits and prevents a concurrent scope change between selection and mutation.
const ROTATE_SCOPED_SQL: &str = "\
WITH scoped AS MATERIALIZED (
    SELECT token_digest FROM sessions
    WHERE token_digest = $1 AND org_id = $7 AND app_id = $8 FOR UPDATE
)
SELECT r.outcome, r.session_id, r.org_id, r.app_id, r.user_id, r.expires_at, r.retry_after,
       r.identity_verified,
       (SELECT d.device_id FROM sessions d WHERE d.token_digest = $1) AS device_id
FROM scoped CROSS JOIN LATERAL rotate_session(scoped.token_digest, $2, $3, $4, $5, $6) r";

const REVOKE_SCOPED_SQL: &str = "\
WITH scoped AS MATERIALIZED (
    SELECT token_digest FROM sessions
    WHERE token_digest = $1 AND org_id = $2 AND app_id = $3 FOR UPDATE
)
SELECT revoke_session(token_digest) FROM scoped";

impl SessionInfo {
    /// `true` while the session is `Issued` and not yet past its expiry.
    #[must_use]
    pub fn is_valid_at(&self, now: Timestamp) -> bool {
        self.state == SessionState::Issued && now < self.expires_at
    }
}

/// Authenticates an issued, unexpired token against current access.
///
/// Current access is the account, app and grant, plus the credential and
/// identity the session was issued for: revoking either ends it, and an
/// unverified identity never authenticates (see [`load_session_in_scope`] for a
/// namespace's grace period). This takes no row locks, so reads never queue
/// behind one another on the shared app row; every state is read at statement
/// time.
///
/// # Errors
///
/// [`AuthError::SessionNotFound`] for an unknown, retired, expired or inaccessible token;
/// [`Error::Db`] on query failure.
pub async fn load_session(pool: &PgPool, token: &SessionToken) -> Result<SessionInfo, Error> {
    load(pool, token, None).await
}

/// Loads a session only in the adapter's trusted org/app scope, admitting an
/// unverified identity within the scope's grace period.
///
/// # Errors
///
/// Same as [`load_session`]; a foreign-scope token is also not found.
pub async fn load_session_in_scope(
    pool: &PgPool,
    token: &SessionToken,
    scope: SessionScope,
) -> Result<SessionInfo, Error> {
    load(pool, token, Some(scope)).await
}

/// One autocommit statement: it needs no explicit transaction, and a single
/// statement takes its own snapshot whatever isolation the deployment defaults to.
async fn load(
    pool: &PgPool,
    token: &SessionToken,
    scope: Option<SessionScope>,
) -> Result<SessionInfo, Error> {
    let digest = token.digest();
    let grace = scope.map_or(UnverifiedGrace::NONE, |scope| scope.unverified_grace);
    let mut query =
        sqlx::query_as(if scope.is_some() { LOAD_SCOPED_SQL } else { LOAD_SESSION_SQL })
            .bind(&digest.as_bytes()[..])
            .bind(grace.as_secs());
    if let Some(scope) = scope {
        query = query.bind(scope.org_id).bind(scope.app_id);
    }
    query.fetch_optional(pool).await?.ok_or(AuthError::SessionNotFound).map_err(Error::Auth)
}

/// Revokes the presented token's whole family, returning whether anything changed.
///
/// Every live session descending from the same login ends, so a logout with an
/// already-rotated token cannot report success while its successor survives.
///
/// # Errors
///
/// Returns [`Error::Db`] when the statement fails.
pub async fn revoke_session(pool: &PgPool, token: &SessionToken) -> Result<bool, Error> {
    revoke(pool, token, None).await
}

/// Revokes only a token in the adapter's trusted scope, including retired tokens.
///
/// # Errors
///
/// Same as [`revoke_session`]. A foreign scope returns false with no mutations.
pub async fn revoke_session_in_scope(
    pool: &PgPool,
    token: &SessionToken,
    scope: SessionScope,
) -> Result<bool, Error> {
    revoke(pool, token, Some(scope)).await
}

async fn revoke(
    pool: &PgPool,
    token: &SessionToken,
    scope: Option<SessionScope>,
) -> Result<bool, Error> {
    let digest = token.digest();
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let mut query =
        sqlx::query_scalar(if scope.is_some() { REVOKE_SCOPED_SQL } else { REVOKE_SESSION_SQL })
            .bind(&digest.as_bytes()[..]);
    if let Some(scope) = scope {
        query = query.bind(scope.org_id).bind(scope.app_id);
    }
    let revoked = query.fetch_optional(&mut *tx).await?.unwrap_or(false);
    tx.commit().await?;
    Ok(revoked)
}

/// Retires an `Issued` session and issues its successor under `sessions`.
///
/// The successor inherits the family and its root, and never expires later than
/// `root + max_lifetime`, so rotation cannot extend a stolen token forever.
/// A session that rotated within `min_rotation_interval` is answered
/// [`Rotation::TooSoon`] without mutating anything. Presenting an
/// already-rotated token is reuse of a retired credential: its whole family is
/// revoked and the answer is [`Rotation::Denied`]. Checks and the rotation
/// itself are atomic.
///
/// # Errors
///
/// Returns [`Error::Db`] when the statement fails, or
/// [`Error::SessionTokenGeneration`] when OS randomness fails.
pub async fn rotate_session(
    pool: &PgPool,
    token: &SessionToken,
    sessions: SessionConfig,
) -> Result<Rotation, Error> {
    rotate(pool, token, sessions, None).await
}

/// Rotates only a token in the adapter's trusted scope, admitting an
/// unverified identity within the scope's grace period.
///
/// # Errors
///
/// Same as [`rotate_session`]. A foreign scope is denied without mutation.
pub async fn rotate_session_in_scope(
    pool: &PgPool,
    token: &SessionToken,
    sessions: SessionConfig,
    scope: SessionScope,
) -> Result<Rotation, Error> {
    rotate(pool, token, sessions, Some(scope)).await
}

async fn rotate(
    pool: &PgPool,
    token: &SessionToken,
    sessions: SessionConfig,
    scope: Option<SessionScope>,
) -> Result<Rotation, Error> {
    let successor = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    let digest = token.digest();
    let next_digest = successor.digest();
    let grace = scope.map_or(UnverifiedGrace::NONE, |scope| scope.unverified_grace);
    // The function waits on locks and re-reads afterwards, so it must not
    // inherit a deployment's REPEATABLE READ transaction default.
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let mut query =
        sqlx::query(if scope.is_some() { ROTATE_SCOPED_SQL } else { ROTATE_SESSION_SQL })
            .bind(&digest.as_bytes()[..])
            .bind(&next_digest.as_bytes()[..])
            .bind(sessions.ttl.as_secs())
            .bind(sessions.max_lifetime.as_secs())
            .bind(i64::from(sessions.min_rotation_interval))
            .bind(grace.as_secs());
    if let Some(scope) = scope {
        query = query.bind(scope.org_id).bind(scope.app_id);
    }
    let row = query.fetch_optional(&mut *tx).await?;
    tx.commit().await?;
    let Some(row) = row else {
        return Ok(Rotation::Denied);
    };
    Rotation::decode(&row, successor)
}

impl Rotation {
    /// Reads one `rotate_session` row. An unexpected outcome is a schema
    /// mismatch, not an authentication decision.
    fn decode(row: &PgRow, successor: SessionToken) -> Result<Self, Error> {
        match row.try_get("outcome")? {
            "too_soon" => {
                let wait: f64 = row.try_get("retry_after")?;
                Ok(Self::TooSoon(Duration::try_from_secs_f64(wait).unwrap_or(Duration::ZERO)))
            }
            "rotated" => {
                Ok(Self::Issued(IssuedSession { session: successor_info(row)?, token: successor }))
            }
            other => Err(Error::Db(sqlx::Error::Protocol(format!(
                "unsupported rotate_session outcome `{other}`"
            )))),
        }
    }
}

/// The successor a rotation or a password change issued, from its row's
/// `session_id`, `org_id`, `app_id`, `user_id`, `expires_at`,
/// `identity_verified` and `device_id` (its predecessor's, which it keeps).
pub(super) fn successor_info(row: &PgRow) -> Result<SessionInfo, sqlx::Error> {
    let expires_at: jiff_sqlx::Timestamp = row.try_get("expires_at")?;
    Ok(SessionInfo {
        session_id: row.try_get("session_id")?,
        org_id: row.try_get("org_id")?,
        app_id: row.try_get("app_id")?,
        user_id: row.try_get("user_id")?,
        expires_at: expires_at.to_jiff(),
        state: SessionState::Issued,
        identity_verified: row.try_get("identity_verified")?,
        device_id: row.try_get("device_id")?,
    })
}

#[cfg(test)]
mod tests;
