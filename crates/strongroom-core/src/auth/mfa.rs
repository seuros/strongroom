//! Session-authenticated TOTP enrollment and removal.

use base64ct::{Base64UrlUnpadded, Encoding as _};
use ring::rand;
use sha2::{Digest as _, Sha256};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::session::{SessionScope, SessionToken};
use super::totp::{SEED_BYTES, TotpError, TotpKey, matching_step};

#[derive(Debug, thiserror::Error)]
pub enum EnrollmentError {
    #[error("invalid session")]
    Session,
    #[error("TOTP is already enrolled")]
    Enrolled,
    #[error("invalid enrollment code")]
    Code,
    #[error(transparent)]
    Password(#[from] crate::Error),
    #[error(transparent)]
    Crypto(#[from] TotpError),
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

pub struct Enrollment {
    pub secret: Zeroizing<String>,
    pub otpauth_uri: Zeroizing<String>,
}

crate::redacted::redacted_debug!(Enrollment);

pub struct RecoveryCodes(pub Vec<Zeroizing<String>>);

crate::redacted::redacted_debug!(RecoveryCodes);

#[derive(FromRow)]
struct Member {
    user_id: Uuid,
    identity_id: Uuid,
}

const SESSION_MEMBER: &str = "\
SELECT s.user_id, s.credential_id, s.identity_id, c.secret_hash
FROM session_context($1, $2) ctx
JOIN sessions s ON s.id = ctx.session_id
JOIN credentials c ON c.id = s.credential_id
WHERE ctx.org_id = $3 AND ctx.app_id = $4";

async fn member(
    db: impl sqlx::PgExecutor<'_>,
    token: &SessionToken,
    scope: SessionScope,
) -> Result<Member, EnrollmentError> {
    sqlx::query_as(SESSION_MEMBER)
        .bind(&token.digest().as_bytes()[..])
        .bind(scope.unverified_grace.as_secs())
        .bind(scope.org_id)
        .bind(scope.app_id)
        .fetch_optional(db)
        .await?
        .ok_or(EnrollmentError::Session)
}

async fn lock_member<'a>(
    pool: &'a PgPool,
    token: &SessionToken,
    scope: SessionScope,
) -> Result<(Transaction<'a, Postgres>, Member), EnrollmentError> {
    let initial = member(pool, token, scope).await?;
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(initial.user_id)
        .fetch_one(&mut *tx)
        .await?;
    let current = member(&mut *tx, token, scope).await?;
    if current.user_id != initial.user_id {
        return Err(EnrollmentError::Session);
    }
    Ok((tx, current))
}

const BEGIN: &str = "\
WITH canceled AS (
    UPDATE credentials SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $1 AND kind = 'totp' AND state = 'Pending'
    RETURNING id
), inserted AS (
    INSERT INTO credentials (id, user_id, kind, state, secret_hash, encrypted_secret)
    SELECT $2, $1, 'totp', 'Pending', '', $3 FROM (SELECT count(*) FROM canceled) barrier
    WHERE NOT EXISTS (
        SELECT 1 FROM credentials WHERE user_id = $1 AND kind = 'totp' AND state = 'Active'
    )
    RETURNING id
), logged AS (
    INSERT INTO events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id)
    SELECT $4, $5, 'user', $1, 'credential', id, 'MfaEnrollBegin', clock_timestamp(), $1, $6
    FROM inserted
)
SELECT id FROM inserted";

/// Starts enrollment, replacing a previously pending seed but never an active one.
///
/// # Errors
///
/// Returns an error for an invalid session, active TOTP, or storage or crypto failure.
pub async fn begin(
    pool: &PgPool,
    token: &SessionToken,
    scope: SessionScope,
    key: &TotpKey,
) -> Result<Enrollment, EnrollmentError> {
    let (mut tx, member) = lock_member(pool, token, scope).await?;
    let id: Uuid = sqlx::query_scalar("SELECT uuidv7()").fetch_one(&mut *tx).await?;
    let seed = Zeroizing::new(random::<SEED_BYTES>()?);
    let encrypted = key.seal(id, member.user_id, &seed)?;
    sqlx::query_scalar::<_, Uuid>(BEGIN)
        .bind(member.user_id)
        .bind(id)
        .bind(encrypted)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(member.identity_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(EnrollmentError::Enrolled)?;
    tx.commit().await?;
    let secret = Zeroizing::new(base32(&seed[..]));
    let otpauth_uri = Zeroizing::new(format!(
        "otpauth://totp/Strongroom:{}?secret={}&issuer=Strongroom&algorithm=SHA1&digits=6&period=30",
        member.user_id, *secret
    ));
    Ok(Enrollment { secret, otpauth_uri })
}

const PENDING: &str = "\
SELECT id, encrypted_secret, floor(extract(epoch FROM clock_timestamp()))::bigint
FROM credentials WHERE user_id = $1 AND kind = 'totp' AND state = 'Pending'";

const CONFIRM: &str = "\
WITH activated AS (
    UPDATE credentials SET state = 'Active', last_used_step = $2, updated_at = clock_timestamp()
    WHERE id = $1 AND kind = 'totp' AND state = 'Pending'
    RETURNING id, user_id
), logged AS (
    INSERT INTO events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id)
    SELECT $3, $4, 'user', user_id, 'credential', id, 'MfaEnrolled',
           clock_timestamp(), user_id, $5 FROM activated
)
SELECT id FROM activated";

/// Activates the pending seed and returns ten recovery codes once.
///
/// # Errors
///
/// Returns an error for an invalid session or code, or storage or crypto failure.
pub async fn confirm(
    pool: &PgPool,
    token: &SessionToken,
    scope: SessionScope,
    key: &TotpKey,
    code: &str,
) -> Result<RecoveryCodes, EnrollmentError> {
    let (mut tx, member) = lock_member(pool, token, scope).await?;
    let (id, encrypted, now): (Uuid, Vec<u8>, i64) = sqlx::query_as(PENDING)
        .bind(member.user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(EnrollmentError::Code)?;
    let seed = key.open(id, member.user_id, &encrypted)?;
    let step = matching_step(&seed, now, code).ok_or(EnrollmentError::Code)?;
    sqlx::query_scalar::<_, Uuid>(CONFIRM)
        .bind(id)
        .bind(step)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(member.identity_id)
        .fetch_one(&mut *tx)
        .await?;
    let codes = first_recovery_set(&mut tx, member.user_id).await?;
    tx.commit().await?;
    Ok(codes)
}

/// Issues recovery codes with a newly enrolled factor unless the member
/// already holds unused ones. An operator reset burns the codes but may leave
/// a passkey, so the next enrollment must not assume an existing set.
pub(super) async fn first_recovery_set(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
) -> Result<RecoveryCodes, EnrollmentError> {
    let held: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM credentials WHERE user_id = $1
         AND kind = 'recovery_code' AND state = 'Active')",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    if held {
        return Ok(RecoveryCodes(Vec::new()));
    }
    let codes = (0..10)
        .map(|_| {
            random::<20>().map(|bytes| Zeroizing::new(Base64UrlUnpadded::encode_string(&bytes)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let hashes: Vec<_> = codes.iter().map(|code| recovery_digest(code)).collect();
    sqlx::query(
        "INSERT INTO credentials (user_id, kind, state, secret_hash)
        SELECT $1, 'recovery_code', 'Active', digest FROM unnest($2::text[]) AS digest",
    )
    .bind(user)
    .bind(hashes)
    .execute(&mut **tx)
    .await?;
    Ok(RecoveryCodes(codes))
}

const REMOVE: &str = "\
WITH revoked AS (
    UPDATE credentials SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $1 AND state IN ('Active', 'Pending') AND (kind = 'totp' OR
        (kind = 'recovery_code' AND NOT EXISTS (SELECT 1 FROM credentials
         WHERE user_id = $1 AND kind = 'webauthn' AND state = 'Active')))
    RETURNING id, kind
), invalidated AS (
    UPDATE tokens SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $1 AND kind = 'mfa_challenge' AND state = 'Issued'
), logged AS (
    INSERT INTO events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id)
    SELECT $2, $3, 'user', $1, 'credential', id, 'MfaRemoved', clock_timestamp(), $1, $4
    FROM revoked WHERE kind = 'totp'
)
SELECT count(*) FROM revoked";

/// Removes TOTP and recovery codes without ending existing sessions.
///
/// # Errors
///
/// Returns an error for an invalid session, incorrect or changed password, or storage failure.
pub async fn remove(
    pool: &PgPool,
    token: &SessionToken,
    scope: SessionScope,
    password: &str,
) -> Result<(), EnrollmentError> {
    remove_with_proof(
        pool,
        token,
        scope,
        super::oidc::StepUp { password: Some(password), code: None, key: None, passkey: None },
    )
    .await
}

/// Removes TOTP after shared credential-management step-up.
///
/// # Errors
///
/// Refuses invalid sessions or proofs and propagates storage errors.
pub async fn remove_with_proof(
    pool: &PgPool,
    token: &SessionToken,
    scope: SessionScope,
    proof: super::oidc::StepUp<'_>,
) -> Result<(), EnrollmentError> {
    let (mut tx, user) = super::oidc::session::lock_member(pool, scope, token, proof).await?;
    let identity: Uuid =
        sqlx::query_scalar("SELECT identity_id FROM sessions WHERE token_digest = $1")
            .bind(&token.digest().as_bytes()[..])
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query_scalar::<_, i64>(REMOVE)
        .bind(user)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(identity)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

fn random<const N: usize>() -> Result<[u8; N], TotpError> {
    let mut bytes = [0; N];
    rand::SecureRandom::fill(&rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| TotpError::Random)?;
    Ok(bytes)
}

pub(super) fn recovery_digest(code: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"strongroom:mfa:recovery:v1:");
    hash.update(code.as_bytes());
    Base64UrlUnpadded::encode_string(&hash.finalize())
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut encoded = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut accumulator = 0_u16;
    let mut bits = 0;
    for &byte in bytes {
        accumulator = (accumulator << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            encoded.push(char::from(ALPHABET[usize::from((accumulator >> bits) & 31)]));
        }
    }
    if bits > 0 {
        encoded.push(char::from(ALPHABET[usize::from((accumulator << (5 - bits)) & 31)]));
    }
    encoded
}
