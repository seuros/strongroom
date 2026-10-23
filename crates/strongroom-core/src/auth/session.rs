//! Session lookup, rotation and revocation.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding};
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgRow;
use sqlx::{FromRow, PgPool, Row as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::SessionConfig;
use crate::error::{AuthError, Error};
use crate::machines::session::SessionState;

const TOKEN_PREFIX: &str = "sr1_";
const TOKEN_SECRET_LEN: usize = 32;
const TOKEN_DIGEST_DOMAIN: &[u8] = b"strongroom:session:v1:";

/// A random bearer secret, independent of the public session record ID.
///
/// It deliberately has no `Display`, serialization, `Copy` or `Clone` support.
pub struct SessionToken {
    secret: Zeroizing<[u8; TOKEN_SECRET_LEN]>,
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
    pub const WIRE_LEN: usize = 47;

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
        let mut secret = Zeroizing::new([0; TOKEN_SECRET_LEN]);
        fill(&mut secret[..]).map_err(|_| SessionTokenError::Randomness)?;
        Ok(Self { secret })
    }

    /// Explicitly exposes the wire credential for delivery to a client.
    ///
    /// The returned owned buffer is zeroized on drop. Copies made by transports
    /// are not guaranteed erased and must never be logged.
    #[must_use]
    pub fn expose(&self) -> Zeroizing<String> {
        let encoded = Zeroizing::new(Base64UrlUnpadded::encode_string(&self.secret[..]));
        let mut wire = Zeroizing::new(String::with_capacity(Self::WIRE_LEN));
        wire.push_str(TOKEN_PREFIX);
        wire.push_str(&encoded);
        wire
    }

    /// Computes a domain-separated digest without exposing the bearer secret.
    #[must_use]
    pub fn digest(&self) -> SessionTokenDigest {
        let mut hasher = Sha256::new();
        hasher.update(TOKEN_DIGEST_DOMAIN);
        hasher.update(&self.secret[..]);
        SessionTokenDigest(hasher.finalize().into())
    }
}

impl FromStr for SessionToken {
    type Err = SessionTokenError;

    fn from_str(wire: &str) -> Result<Self, Self::Err> {
        // Bound input before decoding; never trim or accept UUID credentials.
        (wire.len() == Self::WIRE_LEN).ok_or(SessionTokenError::Invalid)?;
        let encoded = wire.strip_prefix(TOKEN_PREFIX).ok_or(SessionTokenError::Invalid)?;
        let mut secret = Zeroizing::new([0; TOKEN_SECRET_LEN]);
        // base64ct rejects padding, invalid alphabet and nonzero trailing bits.
        Base64UrlUnpadded::decode(encoded, &mut secret[..])
            .map_err(|_| SessionTokenError::Invalid)?;
        Ok(Self { secret })
    }
}

impl SessionTokenDigest {
    /// Exposes the digest for a bound database parameter, never client delivery.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionToken(<redacted>)")
    }
}

impl fmt::Debug for SessionTokenDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionTokenDigest(<redacted>)")
    }
}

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

/// Trusted adapter audience. A namespace name or table is not an authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionScope {
    pub org_id: Uuid,
    pub app_id: Uuid,
}

const LOAD_SESSION_SQL: &str = "\
SELECT session_id, org_id, app_id, user_id, expires_at, state
FROM session_context($1)";

const ROTATE_SESSION_SQL: &str = "\
SELECT outcome, session_id, org_id, app_id, user_id, expires_at, retry_after
FROM rotate_session($1, $2, $3, $4, $5)";

/// Revokes the presented token's whole family, with one event per session.
const REVOKE_SESSION_SQL: &str = "SELECT revoke_session($1)";

const LOAD_SCOPED_SQL: &str = "\
SELECT session_id, org_id, app_id, user_id, expires_at, state
FROM session_context($1) WHERE org_id = $2 AND app_id = $3";

// Materialization gates the mutating function. FOR UPDATE rechecks scope after
// waits and prevents a concurrent scope change between selection and mutation.
const ROTATE_SCOPED_SQL: &str = "\
WITH scoped AS MATERIALIZED (
    SELECT token_digest FROM sessions
    WHERE token_digest = $1 AND org_id = $6 AND app_id = $7 FOR UPDATE
)
SELECT r.outcome, r.session_id, r.org_id, r.app_id, r.user_id, r.expires_at, r.retry_after
FROM scoped CROSS JOIN LATERAL rotate_session(scoped.token_digest, $2, $3, $4, $5) r";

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
/// identity the session was issued for: revoking either ends it. This takes no
/// row locks, so reads never queue behind one another on the shared app row;
/// every state is read at statement time.
///
/// # Errors
///
/// [`AuthError::SessionNotFound`] for an unknown, retired, expired or inaccessible token;
/// [`Error::Db`] on query failure.
pub async fn load_session(pool: &PgPool, token: &SessionToken) -> Result<SessionInfo, Error> {
    load(pool, token, None).await
}

/// Loads a session only in the adapter's trusted org/app scope.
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
    let mut query =
        sqlx::query_as(if scope.is_some() { LOAD_SCOPED_SQL } else { LOAD_SESSION_SQL })
            .bind(&digest.as_bytes()[..]);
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

/// Rotates only a token in the adapter's trusted scope.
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
    // The function waits on locks and re-reads afterwards, so it must not
    // inherit a deployment's REPEATABLE READ transaction default.
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let mut query =
        sqlx::query(if scope.is_some() { ROTATE_SCOPED_SQL } else { ROTATE_SESSION_SQL })
            .bind(&digest.as_bytes()[..])
            .bind(&next_digest.as_bytes()[..])
            .bind(sessions.ttl.as_secs())
            .bind(sessions.max_lifetime.as_secs())
            .bind(i64::from(sessions.min_rotation_interval));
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
                let expires_at: jiff_sqlx::Timestamp = row.try_get("expires_at")?;
                Ok(Self::Issued(IssuedSession {
                    session: SessionInfo {
                        session_id: row.try_get("session_id")?,
                        org_id: row.try_get("org_id")?,
                        app_id: row.try_get("app_id")?,
                        user_id: row.try_get("user_id")?,
                        expires_at: expires_at.to_jiff(),
                        state: SessionState::Issued,
                    },
                    token: successor,
                }))
            }
            other => Err(Error::Db(sqlx::Error::Protocol(format!(
                "unsupported rotate_session outcome `{other}`"
            )))),
        }
    }
}

#[cfg(test)]
mod tests;
