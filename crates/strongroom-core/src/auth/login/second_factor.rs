use base64ct::{Base64UrlUnpadded, Encoding as _};
use ring::rand;
use sha2::{Digest as _, Sha256};

use super::{
    AuthError, Error, FromRow, ISSUE_SESSION_SQL, IdentityState, LOGIN_CONTEXT_SQL, LoginContext,
    LoginPolicy, LoginRequest, LoginResult, MfaChallenge, PgPool, Postgres, SessionState,
    SessionToken, Transaction, Uuid,
};
use crate::auth::passkey::{self, Ceremony};
use crate::auth::session::SessionScope;
use crate::auth::{
    mfa::recovery_digest,
    totp::{TotpKey, matching_step},
};
use crate::config::SessionTtl;
use serde_json::Value;
use webauthn_rs::prelude::Webauthn;

const ISSUE: &str = "\
INSERT INTO tokens
    (user_id, org_id, app_id, identity_id, mfa_credential_id, kind, state, token_digest, expires_at)
VALUES ($1, $2, $3, $4, $5, 'mfa_challenge', 'Issued', $6,
        clock_timestamp() + interval '5 minutes')
RETURNING id";

const LOG: &str = "\
INSERT INTO events
    (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
     user_id, identity_id)
SELECT org_id, app_id, 'user', user_id, 'token', id, $2, clock_timestamp(), user_id, identity_id
FROM tokens WHERE id = $1";

fn digest(secret: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"strongroom:mfa:challenge:v1:");
    hash.update(secret.as_bytes());
    hash.finalize().into()
}

pub(super) async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    request: LoginRequest<'_>,
    context: LoginContext<'_>,
) -> Result<MfaChallenge, Error> {
    issue_bound(
        tx,
        request.org_id,
        request.app_id,
        context.user_id,
        context.identity_id,
        context.credential_id,
    )
    .await
}

pub(in crate::auth) async fn issue_bound(
    tx: &mut Transaction<'_, Postgres>,
    org: Uuid,
    app: Uuid,
    user: Uuid,
    identity: Uuid,
    credential: Uuid,
) -> Result<MfaChallenge, Error> {
    let bytes = zeroize::Zeroizing::new(
        rand::generate::<[u8; 32]>(&rand::SystemRandom::new())
            .map_err(|_| Error::SessionTokenGeneration)?
            .expose(),
    );
    let secret = MfaChallenge(zeroize::Zeroizing::new(format!(
        "srm1_{}",
        Base64UrlUnpadded::encode_string(&bytes[..])
    )));
    let id: Uuid = sqlx::query_scalar(ISSUE)
        .bind(user)
        .bind(org)
        .bind(app)
        .bind(identity)
        .bind(credential)
        .bind(&digest(secret.expose())[..])
        .fetch_one(&mut **tx)
        .await?;
    log(tx, id, "MfaChallengeIssued").await?;
    Ok(secret)
}

async fn log(tx: &mut Transaction<'_, Postgres>, id: Uuid, event: &str) -> Result<(), Error> {
    sqlx::query(LOG).bind(id).bind(event).execute(&mut **tx).await?;
    Ok(())
}

#[derive(FromRow)]
struct Challenge {
    id: Uuid,
    user_id: Uuid,
    org_id: Uuid,
    app_id: Uuid,
    identity_id: Uuid,
    credential_id: Uuid,
    kind: String,
    value: String,
}

const LOOKUP: &str = "\
SELECT t.id, t.user_id, t.org_id, t.app_id, t.identity_id,
       t.mfa_credential_id AS credential_id, i.kind, i.value
FROM tokens t JOIN identities i ON i.id = t.identity_id
WHERE t.token_digest = $1 AND t.kind = 'mfa_challenge' AND t.state = 'Issued'
  AND t.expires_at > clock_timestamp()
  AND ($2::uuid IS NULL OR (t.org_id = $2 AND t.app_id = $3))";

const LIVE: &str = "\
SELECT id FROM tokens WHERE id = $1 AND state = 'Issued' AND expires_at > clock_timestamp()
FOR UPDATE";

pub(in crate::auth) const THROTTLED: &str = "\
SELECT EXISTS (SELECT 1 FROM mfa_login_locks
WHERE user_id = $1 AND failures >= 10 AND expires_at > clock_timestamp())";

/// Counts one failure against the challenge and the user's budget. The tenth
/// failure in a window locks for `5 min * 2^strikes` (capped at 24 h) and adds
/// a strike; strikes are forgiven once the last window ended 24 h ago.
/// `excluded.expires_at - 5 min` is this statement's single clock reading.
/// Returns the lock's end when this failure engaged a lock.
const FAILURE: &str = "\
WITH failed AS (
    UPDATE tokens SET mfa_failures = mfa_failures + 1,
        state = CASE WHEN mfa_failures = 4 THEN 'Revoked' ELSE 'Issued' END,
        updated_at = clock_timestamp()
    WHERE id = $1 RETURNING user_id
), counted AS (
    INSERT INTO mfa_login_locks AS l (user_id, failures, expires_at, strikes)
    SELECT user_id, 1, clock_timestamp() + interval '5 minutes', 0
    FROM (SELECT user_id FROM failed UNION ALL SELECT $2::uuid WHERE $1 IS NULL) target
    ON CONFLICT (user_id) DO UPDATE
    SET failures = CASE WHEN l.expires_at <= excluded.expires_at - interval '5 minutes'
                        THEN 1 ELSE l.failures + 1 END,
        strikes = CASE
            WHEN l.expires_at <= excluded.expires_at - interval '5 minutes' - interval '24 hours'
                THEN 0
            WHEN l.expires_at > excluded.expires_at - interval '5 minutes' AND l.failures = 9
                THEN l.strikes + 1
            ELSE l.strikes END,
        expires_at = CASE
            WHEN l.expires_at <= excluded.expires_at - interval '5 minutes'
                THEN excluded.expires_at
            WHEN l.failures = 9
                THEN excluded.expires_at - interval '5 minutes'
                     + least(interval '5 minutes' * power(2, least(l.strikes, 9)),
                             interval '24 hours')
            ELSE l.expires_at END
    RETURNING failures, strikes, expires_at
)
SELECT strikes, expires_at FROM counted WHERE failures = 10";

const LOCKED: &str = "\
INSERT INTO events
    (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
     user_id, identity_id, meta)
VALUES ($2, $3, 'system', NULL, 'user', $4, 'MfaLocked', clock_timestamp(), $4,
        (SELECT identity_id FROM tokens WHERE id = $1),
        jsonb_build_object('strikes', $5::int, 'until', $6::timestamptz))";

/// Counts one second-factor failure, against `challenge` when there is one,
/// and audits the lock it engages.
pub(in crate::auth) async fn count_failure(
    tx: &mut Transaction<'_, Postgres>,
    challenge: Option<Uuid>,
    user: Uuid,
    org: Uuid,
    app: Uuid,
) -> Result<(), Error> {
    let locked: Option<(i32, jiff_sqlx::Timestamp)> = sqlx::query_as(FAILURE)
        .bind(challenge)
        .bind(challenge.is_none().then_some(user))
        .fetch_optional(&mut **tx)
        .await?;
    if let Some((strikes, until)) = locked {
        sqlx::query(LOCKED)
            .bind(challenge)
            .bind(org)
            .bind(app)
            .bind(user)
            .bind(strikes)
            .bind(until)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

pub(in crate::auth) const CLEARED: &str = "DELETE FROM mfa_login_locks WHERE user_id = $1";

/// Redeems one challenge, in its original scope and only while the binding is live.
///
/// # Errors
///
/// Returns a credential refusal or a database or randomness error.
pub async fn redeem_mfa(
    pool: &PgPool,
    scope: Option<crate::auth::session::SessionScope>,
    policy: LoginPolicy,
    key: &TotpKey,
    challenge: &str,
    code: &str,
) -> Result<LoginResult, Error> {
    redeem_mfa_code(pool, scope, policy, Some(key), challenge, code).await
}

/// Redeems a text proof. A recovery code does not require a TOTP key.
///
/// # Errors
///
/// Refuses invalid challenges and codes, or returns a storage error.
pub async fn redeem_mfa_code(
    pool: &PgPool,
    scope: Option<SessionScope>,
    policy: LoginPolicy,
    key: Option<&TotpKey>,
    challenge: &str,
    code: &str,
) -> Result<LoginResult, Error> {
    redeem(pool, scope, policy, challenge, Proof::Code(key, code)).await
}

enum Proof<'a> {
    Code(Option<&'a TotpKey>, &'a str),
    Passkey(&'a Webauthn, &'a str, &'a Value),
}

/// Consumes a passkey MFA ceremony and redeems its parent challenge.
///
/// # Errors
///
/// Refuses invalid challenges, ceremonies and assertions.
pub async fn redeem_passkey_factor(
    pool: &PgPool,
    scope: SessionScope,
    policy: LoginPolicy,
    challenge: &str,
    rp: &Webauthn,
    ceremony: &str,
    assertion: &Value,
) -> Result<LoginResult, Error> {
    redeem(pool, Some(scope), policy, challenge, Proof::Passkey(rp, ceremony, assertion)).await
}

async fn lookup(
    pool: &PgPool,
    scope: Option<SessionScope>,
    challenge: &str,
) -> Result<Challenge, Error> {
    if challenge.len() != 48 || !challenge.starts_with("srm1_") {
        return Err(AuthError::InvalidCredentials.into());
    }
    sqlx::query_as(LOOKUP)
        .bind(&digest(challenge)[..])
        .bind(scope.map(|s| s.org_id))
        .bind(scope.map(|s| s.app_id))
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| AuthError::InvalidCredentials.into())
}

/// Starts passkey MFA for the challenge's exact user and namespace.
///
/// # Errors
///
/// Refuses invalid or blocked challenges or users without a usable passkey.
pub async fn begin_passkey_factor(
    pool: &PgPool,
    scope: SessionScope,
    policy: LoginPolicy,
    challenge: &str,
    rp: &Webauthn,
) -> Result<Ceremony, Error> {
    let challenge = lookup(pool, Some(scope), challenge).await?;
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    lock_binding(&mut tx, &challenge, policy).await?;
    check_budget(&mut tx, &challenge).await?;
    let options = passkey::begin_factor(
        &mut tx,
        scope,
        rp,
        challenge.user_id,
        challenge.identity_id,
        challenge.id,
    )
    .await?;
    tx.commit().await?;
    Ok(options)
}

async fn check_budget(
    tx: &mut Transaction<'_, Postgres>,
    challenge: &Challenge,
) -> Result<(), Error> {
    let live = sqlx::query_scalar::<_, Uuid>(LIVE)
        .bind(challenge.id)
        .fetch_optional(&mut **tx)
        .await?
        .is_some();
    let throttled: bool =
        sqlx::query_scalar(THROTTLED).bind(challenge.user_id).fetch_one(&mut **tx).await?;
    if !live || throttled {
        return Err(AuthError::InvalidCredentials.into());
    }
    Ok(())
}

async fn redeem(
    pool: &PgPool,
    scope: Option<SessionScope>,
    policy: LoginPolicy,
    challenge: &str,
    proof: Proof<'_>,
) -> Result<LoginResult, Error> {
    let challenge = lookup(pool, scope, challenge).await?;
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let verified = lock_binding(&mut tx, &challenge, policy).await?;
    check_budget(&mut tx, &challenge).await?;
    let factor = match proof {
        Proof::Code(key, code) => prove_code(&mut tx, challenge.user_id, key, code).await?,
        Proof::Passkey(rp, ceremony, assertion) => {
            let scope = scope.ok_or(AuthError::InvalidCredentials)?;
            passkey::prove_factor(
                &mut tx,
                scope,
                rp,
                challenge.user_id,
                challenge.id,
                ceremony,
                assertion,
            )
            .await?
            .map(|id| Factor { amr: "hwk", credential: Some(id) })
        }
    };
    let Some(factor) = factor else {
        let c = &challenge;
        log(&mut tx, c.id, "MfaFailed").await?;
        count_failure(&mut tx, Some(c.id), c.user_id, c.org_id, c.app_id).await?;
        tx.commit().await?;
        return Err(AuthError::InvalidCredentials.into());
    };
    let session = finish(&mut tx, &challenge, policy.ttl, verified, factor).await?;
    tx.commit().await?;
    Ok(session)
}

async fn lock_binding(
    tx: &mut Transaction<'_, Postgres>,
    challenge: &Challenge,
    policy: LoginPolicy,
) -> Result<bool, Error> {
    if challenge.kind == "oidc" {
        let binding = crate::auth::oidc::session::lock_identity(
            tx,
            challenge.org_id,
            challenge.app_id,
            &challenge.value,
        )
        .await?
        .ok_or(AuthError::InvalidCredentials)?;
        if (binding.user_id, binding.identity_id, binding.credential_id)
            != (challenge.user_id, challenge.identity_id, challenge.credential_id)
        {
            return Err(AuthError::InvalidCredentials.into());
        }
        return Ok(true);
    }
    let row = sqlx::query(LOGIN_CONTEXT_SQL)
        .bind(challenge.org_id)
        .bind(challenge.app_id)
        .bind(&challenge.kind)
        .bind(&challenge.value)
        .bind(policy.unverified_grace.as_secs())
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AuthError::InvalidCredentials)?;
    let locked = LoginContext::from_row(&row)?;
    locked.ensure_active()?;
    if locked.user_id != challenge.user_id
        || locked.identity_id != challenge.identity_id
        || locked.credential_id != challenge.credential_id
    {
        return Err(AuthError::InvalidCredentials.into());
    }
    Ok(locked.identity_state == IdentityState::Verified)
}

const FACTOR: &str = "\
SELECT id, encrypted_secret, floor(extract(epoch FROM clock_timestamp()))::bigint
FROM credentials WHERE user_id = $1 AND kind = 'totp' AND state = 'Active'";
const ADVANCE: &str = "\
UPDATE credentials SET last_used_step = $2, updated_at = clock_timestamp()
WHERE id = $1 AND kind = 'totp' AND state = 'Active' AND last_used_step < $2";
const BURN: &str = "\
UPDATE credentials SET state = 'Revoked', updated_at = clock_timestamp()
WHERE user_id = $1 AND kind = 'recovery_code' AND state = 'Active' AND secret_hash = $2";

/// The second factor that answered a challenge: its `amr` entry and, for TOTP
/// and passkeys, the credential whose revocation ends the session.
pub(in crate::auth) struct Factor {
    pub(in crate::auth) amr: &'static str,
    pub(in crate::auth) credential: Option<Uuid>,
}

pub(in crate::auth) async fn prove_code(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    key: Option<&TotpKey>,
    code: &str,
) -> Result<Option<Factor>, Error> {
    if code.len() == 27 {
        let burned =
            sqlx::query(BURN).bind(user).bind(recovery_digest(code)).execute(&mut **tx).await?;
        return Ok(
            (burned.rows_affected() == 1).then_some(Factor { amr: "recovery", credential: None })
        );
    }
    let current: Option<(Uuid, Vec<u8>, i64)> =
        sqlx::query_as(FACTOR).bind(user).fetch_optional(&mut **tx).await?;
    let Some((id, encrypted, now)) = current else { return Ok(None) };
    let key = key.ok_or(Error::MfaSecretUnreadable)?;
    // A key mismatch must surface as a fault, not as the user's bad code:
    // counting it would lock out every enrolled user after a key mistake.
    let seed = key.open(id, user, &encrypted).map_err(|_| Error::MfaSecretUnreadable)?;
    let Some(step) = matching_step(&seed, now, code) else { return Ok(None) };
    let updated = sqlx::query(ADVANCE).bind(id).bind(step).execute(&mut **tx).await?;
    Ok((updated.rows_affected() == 1).then_some(Factor { amr: "otp", credential: Some(id) }))
}

async fn finish(
    tx: &mut Transaction<'_, Postgres>,
    challenge: &Challenge,
    ttl: SessionTtl,
    identity_verified: bool,
    factor: Factor,
) -> Result<LoginResult, Error> {
    let consumed = sqlx::query(
        "UPDATE tokens SET state = 'Consumed', consumed_at = clock_timestamp(),
         updated_at = clock_timestamp() WHERE id = $1 AND state = 'Issued'
         AND expires_at > clock_timestamp()",
    )
    .bind(challenge.id)
    .execute(&mut **tx)
    .await?;
    if consumed.rows_affected() != 1 {
        return Err(AuthError::InvalidCredentials.into());
    }
    log(tx, challenge.id, if factor.amr == "recovery" { "MfaRecoveryUsed" } else { "MfaVerified" })
        .await?;
    sqlx::query(CLEARED).bind(challenge.user_id).execute(&mut **tx).await?;
    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    let (session_id, expires_at): (Uuid, jiff_sqlx::Timestamp) = sqlx::query_as(ISSUE_SESSION_SQL)
        .bind(challenge.user_id)
        .bind(challenge.org_id)
        .bind(challenge.app_id)
        .bind(SessionState::Issued)
        .bind(ttl.as_secs())
        .bind(&token.digest().as_bytes()[..])
        .bind(challenge.credential_id)
        .bind(challenge.identity_id)
        .bind([if challenge.kind == "oidc" { "fed" } else { "pwd" }, factor.amr])
        .fetch_one(&mut **tx)
        .await?;
    if let Some(credential) = factor.credential {
        sqlx::query("UPDATE sessions SET factor_credential_id = $2 WHERE id = $1")
            .bind(session_id)
            .bind(credential)
            .execute(&mut **tx)
            .await?;
    }
    Ok(LoginResult {
        session_id,
        user_id: challenge.user_id,
        token,
        expires_at: expires_at.to_jiff(),
        identity_verified,
    })
}
