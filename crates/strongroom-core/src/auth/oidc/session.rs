//! Transactional redemption of verified OIDC assertions.

use sqlx::{FromRow, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::VerifiedIdentity;
use crate::auth::login::{
    ISSUE_SESSION_SQL, LoginResult, PasswordLogin, has_login_factor, second_factor,
};
use crate::auth::session::{SessionScope, SessionToken};
use crate::config::SessionTtl;
use crate::machines::session::SessionState;
use crate::{AuthError, Error};

#[derive(FromRow)]
#[allow(clippy::struct_field_names)] // Match the database binding column names.
pub(in crate::auth) struct Binding {
    pub user_id: Uuid,
    pub identity_id: Uuid,
    pub credential_id: Uuid,
}

const OWNER: &str = "\
SELECT u.id FROM users u JOIN identities i ON i.user_id = u.id
WHERE i.org_id = $1 AND i.kind = 'oidc' AND i.value = $2 FOR UPDATE OF u";

const BINDING: &str = "\
SELECT i.user_id, i.id AS identity_id, c.id AS credential_id
FROM identities i
JOIN credentials c ON c.identity_id = i.id AND c.user_id = i.user_id
JOIN accounts a ON a.org_id = i.org_id AND a.user_id = i.user_id
JOIN apps app ON app.org_id = i.org_id AND app.id = $2
JOIN app_grants g ON g.app_id = app.id AND g.user_id = i.user_id
WHERE i.org_id = $1 AND i.kind = 'oidc' AND i.value = $3 AND i.user_id = $4
  AND i.state = 'Verified' AND c.kind = 'federated' AND c.state = 'Active'
  AND a.state = 'Active' AND app.state = 'Active' AND g.state = 'Granted'
FOR UPDATE OF c FOR SHARE OF i, a, app, g";

pub(in crate::auth) async fn lock_identity(
    tx: &mut Transaction<'_, Postgres>,
    org: Uuid,
    app: Uuid,
    value: &str,
) -> Result<Option<Binding>, Error> {
    let user: Option<Uuid> =
        sqlx::query_scalar(OWNER).bind(org).bind(value).fetch_optional(&mut **tx).await?;
    let Some(user) = user else { return Ok(None) };
    let binding = sqlx::query_as(BINDING)
        .bind(org)
        .bind(app)
        .bind(value)
        .bind(user)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AuthError::InvalidCredentials)?;
    Ok(Some(binding))
}

const REPLAY: &str = "\
INSERT INTO tokens (org_id, app_id, user_id, identity_id, kind, state, token_digest,
                    expires_at, consumed_at)
SELECT $1, $2, $3, $4, 'oidc_replay', 'Consumed', $5, to_timestamp($6::bigint), clock_timestamp()
WHERE to_timestamp($6::bigint) > clock_timestamp()
ON CONFLICT (token_digest) DO NOTHING RETURNING id";

const AUDIT: &str = "\
INSERT INTO events (org_id, app_id, actor_type, actor_id, subject_type, subject_id,
                    event_type, at, user_id, identity_id)
VALUES ($1, $2, 'user', $3, 'identity', $4, $5, clock_timestamp(), $3, $4)";

/// Records a refusal without storing the assertion or identifying claims.
///
/// # Errors
///
/// Returns a database error if the audit write fails.
pub async fn record_rejection(
    pool: &PgPool,
    scope: SessionScope,
    reason: &'static str,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO events (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, meta)
         SELECT org_id, id, 'system', 'app', id, 'OidcRejected', clock_timestamp(),
                jsonb_build_object('reason', $3::text)
         FROM apps WHERE org_id = $1 AND id = $2",
    ).bind(scope.org_id).bind(scope.app_id).bind(reason).execute(pool).await?;
    Ok(())
}

const SIGNUP: &str = "\
WITH admitted AS MATERIALIZED (
    SELECT id FROM apps WHERE org_id = $1 AND id = $2 AND state = 'Active' FOR SHARE
), member AS (
    INSERT INTO users (id) SELECT uuidv7() FROM admitted RETURNING id
), account AS (
    INSERT INTO accounts (org_id, user_id, state) SELECT $1, id, 'Active' FROM member
), granted AS (
    INSERT INTO app_grants (app_id, user_id, state) SELECT $2, id, 'Granted' FROM member
), identity AS (
    INSERT INTO identities (org_id, user_id, kind, value, state)
    SELECT $1, id, 'oidc', $3, 'Verified' FROM member RETURNING id, user_id
), credential AS (
    INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
    SELECT user_id, id, 'federated', 'Active', '' FROM identity
    RETURNING user_id, identity_id, id AS credential_id
)
SELECT * FROM credential";

/// Redeems a verified assertion, optionally creating a new account.
///
/// # Errors
///
/// Returns an authentication refusal for an unknown, disabled or replayed
/// assertion, or an infrastructure error when the transaction fails.
pub async fn federated_login(
    pool: &PgPool,
    scope: SessionScope,
    ttl: SessionTtl,
    assertion: &VerifiedIdentity,
    provider: &crate::config::OidcProvider,
) -> Result<PasswordLogin, Error> {
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    // Serialize signup for the same subject before looking it up again.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 723819))")
        .bind(format!("{}:{}", scope.org_id, assertion.value))
        .execute(&mut *tx)
        .await?;
    let binding = match lock_identity(&mut tx, scope.org_id, scope.app_id, &assertion.value).await?
    {
        Some(binding) => binding,
        None if provider.allow_signup => {
            let binding = sqlx::query_as(SIGNUP)
                .bind(scope.org_id)
                .bind(scope.app_id)
                .bind(&assertion.value)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(AuthError::InvalidCredentials)?;
            audit(&mut tx, scope, &binding, "OidcSignup").await?;
            binding
        }
        None => return Err(AuthError::InvalidCredentials.into()),
    };
    consume(&mut tx, scope, &binding, assertion).await?;
    audit(&mut tx, scope, &binding, "OidcLogin").await?;
    let result = if has_login_factor(&mut tx, binding.user_id, scope.org_id).await? {
        PasswordLogin::MfaRequired(
            second_factor::issue_bound(
                &mut tx,
                scope.org_id,
                scope.app_id,
                binding.user_id,
                binding.identity_id,
                binding.credential_id,
            )
            .await?,
        )
    } else {
        PasswordLogin::Session(issue(&mut tx, scope, ttl, binding).await?)
    };
    tx.commit().await?;
    Ok(result)
}

async fn consume(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    binding: &Binding,
    assertion: &VerifiedIdentity,
) -> Result<(), Error> {
    sqlx::query_scalar::<_, Uuid>(REPLAY)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(binding.user_id)
        .bind(binding.identity_id)
        .bind(&assertion.replay_digest[..])
        .bind(assertion.replay_until)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(AuthError::InvalidCredentials)?;
    Ok(())
}

async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    binding: &Binding,
    event: &str,
) -> Result<(), Error> {
    sqlx::query(AUDIT)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(binding.user_id)
        .bind(binding.identity_id)
        .bind(event)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn issue(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    ttl: SessionTtl,
    binding: Binding,
) -> Result<LoginResult, Error> {
    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    let (session_id, expires_at): (Uuid, jiff_sqlx::Timestamp) = sqlx::query_as(ISSUE_SESSION_SQL)
        .bind(binding.user_id)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(SessionState::Issued)
        .bind(ttl.as_secs())
        .bind(&token.digest().as_bytes()[..])
        .bind(binding.credential_id)
        .bind(binding.identity_id)
        .bind(["fed"])
        .fetch_one(&mut **tx)
        .await?;
    Ok(LoginResult {
        session_id,
        user_id: binding.user_id,
        expires_at: expires_at.to_jiff(),
        token,
        identity_verified: true,
    })
}

/// Fresh proof supplied with a credential-management request.
pub struct StepUp<'a> {
    pub password: Option<&'a str>,
    pub code: Option<&'a str>,
    pub key: Option<&'a crate::auth::totp::TotpKey>,
    pub passkey: Option<PasskeyProof<'a>>,
}

#[derive(Clone, Copy)]
pub struct PasskeyProof<'a> {
    pub rp: &'a webauthn_rs::prelude::Webauthn,
    pub ceremony: &'a str,
    pub assertion: &'a serde_json::Value,
}

const SESSION_OWNER: &str = "\
SELECT s.user_id, s.id, s.amr[1] IN ('fed', 'hwk')
    AND s.root_issued_at > clock_timestamp() - interval '10 minutes'
FROM session_context($1, $2) ctx JOIN sessions s ON s.id = ctx.session_id
WHERE ctx.org_id = $3 AND ctx.app_id = $4";

const PASSWORDS: &str = "\
SELECT id, secret_hash FROM credentials
WHERE user_id = $1 AND kind = 'password' AND state = 'Active'
ORDER BY id LIMIT 1";

pub(in crate::auth) async fn lock_member(
    pool: &PgPool,
    scope: SessionScope,
    token: &SessionToken,
    proof: StepUp<'_>,
) -> Result<(Transaction<'static, Postgres>, Uuid), Error> {
    let digest = token.digest();
    let lookup = || {
        sqlx::query_as::<_, (Uuid, Uuid, bool)>(SESSION_OWNER)
            .bind(&digest.as_bytes()[..])
            .bind(scope.unverified_grace.as_secs())
            .bind(scope.org_id)
            .bind(scope.app_id)
    };
    let (user, session, _) =
        lookup().fetch_optional(pool).await?.ok_or(AuthError::InvalidCredentials)?;
    let password = || sqlx::query_as::<_, (Uuid, String)>(PASSWORDS).bind(user);
    let snapshot = password().fetch_optional(pool).await?;
    if let Some((_, hash)) = &snapshot {
        crate::auth::password::verify_and_upgrade(
            hash.clone(),
            proof.password.ok_or(AuthError::InvalidCredentials)?.to_owned(),
        )
        .await?;
    }
    let mut tx = lock_step_up_rows(pool, user, session).await?;
    let current = lookup().fetch_optional(&mut *tx).await?;
    if !current.is_some_and(|(owner, id, fresh)| {
        owner == user && id == session && (snapshot.is_some() || fresh)
    }) || password().fetch_optional(&mut *tx).await? != snapshot
    {
        return Err(AuthError::InvalidCredentials.into());
    }
    if has_login_factor(&mut tx, user, scope.org_id).await? {
        let throttled: bool =
            sqlx::query_scalar(second_factor::THROTTLED).bind(user).fetch_one(&mut *tx).await?;
        if throttled {
            return Err(AuthError::InvalidCredentials.into());
        }
        let verified = if let Some(passkey) = proof.passkey {
            crate::auth::passkey::prove_bound(
                &mut tx,
                scope,
                passkey.rp,
                user,
                session,
                passkey.ceremony,
                passkey.assertion,
                true,
            )
            .await?
        } else if let Some(code) = proof.code {
            second_factor::prove_code(&mut tx, user, proof.key, code).await?.is_some()
        } else {
            false
        };
        if !verified {
            let locked: Option<(i32, jiff_sqlx::Timestamp)> =
                sqlx::query_as(second_factor::FAILURE)
                    .bind(None::<Uuid>)
                    .bind(user)
                    .fetch_optional(&mut *tx)
                    .await?;
            if let Some((strikes, until)) = locked {
                sqlx::query(
                    "INSERT INTO events (org_id, app_id, actor_type, subject_type, subject_id,
                                         event_type, user_id, meta)
                     VALUES ($1, $2, 'system', 'user', $3, 'MfaLocked', $3,
                             jsonb_build_object('strikes', $4::int, 'until', $5::timestamptz))",
                )
                .bind(scope.org_id)
                .bind(scope.app_id)
                .bind(user)
                .bind(strikes)
                .bind(until)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            return Err(AuthError::InvalidCredentials.into());
        }
        sqlx::query(second_factor::CLEARED).bind(user).execute(&mut *tx).await?;
        // Spend the proof even if the operation refuses or its database work fails.
        // Release both locks before reacquiring them in the same order, then
        // revalidate the session and password snapshot across the gap.
        tx.commit().await?;
        tx = lock_step_up_rows(pool, user, session).await?;
        if !lookup().fetch_optional(&mut *tx).await?.is_some_and(|(owner, id, fresh)| {
            owner == user && id == session && (snapshot.is_some() || fresh)
        }) || password().fetch_optional(&mut *tx).await? != snapshot
        {
            return Err(AuthError::InvalidCredentials.into());
        }
    }
    Ok((tx, user))
}

async fn lock_step_up_rows(
    pool: &PgPool,
    user: Uuid,
    session: Uuid,
) -> Result<Transaction<'static, Postgres>, Error> {
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user)
        .fetch_one(&mut *tx)
        .await?;
    sqlx::query("SELECT id FROM sessions WHERE id = $1 FOR UPDATE")
        .bind(session)
        .fetch_optional(&mut *tx)
        .await?;
    Ok(tx)
}

const LINK: &str = "\
WITH identity AS (
    INSERT INTO identities (org_id, user_id, kind, value, state)
    VALUES ($1, $2, 'oidc', $3, 'Verified') ON CONFLICT DO NOTHING RETURNING id, user_id
)
INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
SELECT user_id, id, 'federated', 'Active', '' FROM identity
RETURNING user_id, identity_id, id AS credential_id";

/// Links a fresh verified assertion without using email as proof of ownership.
///
/// # Errors
///
/// Refuses invalid sessions, existing identities and replayed assertions.
pub async fn link(
    pool: &PgPool,
    scope: SessionScope,
    token: &SessionToken,
    assertion: &VerifiedIdentity,
    proof: StepUp<'_>,
) -> Result<Uuid, Error> {
    let (mut tx, user) = lock_member(pool, scope, token, proof).await?;
    let binding = sqlx::query_as(LINK)
        .bind(scope.org_id)
        .bind(user)
        .bind(&assertion.value)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::InvalidCredentials)?;
    consume(&mut tx, scope, &binding, assertion).await?;
    audit(&mut tx, scope, &binding, "OidcLinked").await?;
    tx.commit().await?;
    Ok(binding.identity_id)
}

const UNLINK: &str = "\
WITH revoked AS (
    UPDATE credentials c SET state = 'Revoked', updated_at = clock_timestamp()
    FROM identities i
    WHERE i.id = $1 AND i.org_id = $2 AND i.user_id = $3 AND i.kind = 'oidc'
      AND c.identity_id = i.id AND c.user_id = $3 AND c.kind = 'federated' AND c.state = 'Active'
      AND has_other_login($3, $2, c.id)
    RETURNING c.user_id, c.identity_id, c.id AS credential_id
), retired AS (
    UPDATE identities i SET state = 'Disabled', value = 'unlinked:' || i.id::text,
        updated_at = clock_timestamp()
    FROM revoked r WHERE i.id = r.identity_id
), ended AS (
    UPDATE sessions s SET state = 'Revoked', updated_at = clock_timestamp()
    FROM revoked r WHERE s.credential_id = r.credential_id AND s.state IN ('Issued', 'Rotated')
    RETURNING s.id, s.org_id, s.app_id, s.user_id, s.identity_id
), logged AS (
    INSERT INTO events (org_id, app_id, actor_type, actor_id, subject_type, subject_id,
                        event_type, at, user_id, identity_id)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Revoke',
           clock_timestamp(), user_id, identity_id FROM ended
)
SELECT * FROM revoked";

/// Revokes a linked credential only when another verified login remains.
///
/// # Errors
///
/// Refuses invalid sessions, foreign identities, and removal of the last login.
pub async fn unlink(
    pool: &PgPool,
    scope: SessionScope,
    token: &SessionToken,
    identity: Uuid,
    proof: StepUp<'_>,
) -> Result<(), Error> {
    let (mut tx, user) = lock_member(pool, scope, token, proof).await?;
    let binding = sqlx::query_as(UNLINK)
        .bind(identity)
        .bind(scope.org_id)
        .bind(user)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::InvalidCredentials)?;
    audit(&mut tx, scope, &binding, "OidcUnlinked").await?;
    tx.commit().await?;
    Ok(())
}
