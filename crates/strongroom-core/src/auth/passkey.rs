//! Discoverable passkey authentication.

use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;
pub use webauthn_rs::prelude::Webauthn as RelyingParty;
use webauthn_rs::prelude::{AuthenticationResult, Passkey, Webauthn, WebauthnError};

use super::login::{ISSUE_SESSION_SQL, LoginResult};
use super::session::{SessionScope, SessionToken};
use crate::config::SessionTtl;
use crate::{AuthError, Error};

mod factor;
mod registration;
pub(in crate::auth) use factor::prove_bound;
pub(super) use factor::{begin_factor, prove_factor};
pub use registration::{
    begin_registration, begin_registration_named, display_name_valid, finish_registration,
};
mod removal;
pub use removal::remove;

#[cfg(test)]
mod tests;

#[derive(Serialize)]
pub struct Ceremony {
    pub ceremony: zeroize::Zeroizing<String>,
    pub options: Value,
}

const BEGIN: &str = "\
INSERT INTO tokens (org_id, app_id, kind, state, token_digest, expires_at, ceremony_state)
SELECT org_id, id, 'webauthn_authentication', 'Issued', $3,
       clock_timestamp() + interval '5 minutes', $4::text::jsonb
FROM apps WHERE org_id = $1 AND id = $2 AND state = 'Active'
RETURNING id";

fn refused() -> Error {
    AuthError::InvalidCredentials.into()
}

/// Serializes ceremony state or options; a value that cannot be encoded refuses.
fn encode<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value).map_err(|_| refused())
}

impl Ceremony {
    fn new(token: &SessionToken, options: impl Serialize) -> Result<Self, Error> {
        Ok(Self {
            ceremony: token.expose(),
            options: serde_json::to_value(options).map_err(|_| refused())?,
        })
    }
}

/// Starts a passkey step-up challenge bound to the current live session.
///
/// # Errors
///
/// Refuses invalid sessions and members without an active passkey.
pub async fn begin_step_up(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    member: &SessionToken,
) -> Result<Ceremony, Error> {
    let digest = member.digest();
    let mut tx = pool.begin().await?;
    let session: Uuid =
        sqlx::query_scalar("SELECT id FROM sessions WHERE token_digest = $1 FOR UPDATE")
            .bind(&digest.as_bytes()[..])
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(refused)?;
    let (user, identity): (Uuid, Uuid) = sqlx::query_as(
        "SELECT ctx.user_id, s.identity_id
         FROM session_context($1, $2) ctx JOIN sessions s ON s.id = ctx.session_id
         WHERE ctx.org_id = $3 AND ctx.app_id = $4 AND ctx.session_id = $5",
    )
    .bind(&digest.as_bytes()[..])
    .bind(scope.unverified_grace.as_secs())
    .bind(scope.org_id)
    .bind(scope.app_id)
    .bind(session)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(refused)?;
    let result = factor::begin_bound(&mut tx, scope, rp, user, identity, session, true).await?;
    tx.commit().await?;
    Ok(result)
}

/// Records a refused ceremony without recording credentials or payloads.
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
         SELECT org_id, id, 'system', 'app', id, 'PasskeyRejected', clock_timestamp(),
                jsonb_build_object('reason', $3::text)
         FROM apps WHERE org_id = $1 AND id = $2",
    ).bind(scope.org_id).bind(scope.app_id).bind(reason).execute(pool).await?;
    Ok(())
}

/// Starts discoverable authentication, storing state only on the server.
///
/// # Errors
///
/// Refuses an inactive app or a ceremony that cannot be initialized.
pub async fn begin_login(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
) -> Result<Ceremony, Error> {
    let (options, state) = rp.start_discoverable_authentication().map_err(|_| refused())?;
    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    let mut tx = pool.begin().await?;
    sqlx::query(
        "DELETE FROM tokens WHERE id IN (
        SELECT id FROM tokens WHERE app_id = $1 AND expires_at <= clock_timestamp()
          AND kind = 'webauthn_authentication' AND user_id IS NULL
        ORDER BY expires_at LIMIT 64 FOR UPDATE SKIP LOCKED)",
    )
    .bind(scope.app_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query_scalar::<_, Uuid>(BEGIN)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&token.digest().as_bytes()[..])
        .bind(encode(&state)?)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(refused)?;
    tx.commit().await?;
    Ceremony::new(&token, options)
}

const TAKE: &str = "\
WITH previous AS MATERIALIZED (
    SELECT id, ceremony_state FROM tokens
    WHERE org_id = $1 AND app_id = $2 AND token_digest = $3
      AND kind = 'webauthn_authentication' AND user_id IS NULL AND state = 'Issued'
      AND expires_at > clock_timestamp() FOR UPDATE
)
DELETE FROM tokens t USING previous p WHERE t.id = p.id RETURNING p.ceremony_state::text";

const BINDING: &str = "\
SELECT c.id, i.id, c.passkey::text, c.sign_count
FROM credentials c JOIN identities i ON i.id = c.identity_id AND i.user_id = c.user_id
JOIN accounts a ON a.org_id = i.org_id AND a.user_id = c.user_id
JOIN apps app ON app.org_id = a.org_id AND app.id = $2
JOIN app_grants g ON g.app_id = app.id AND g.user_id = c.user_id
WHERE i.org_id = $1 AND c.user_id = $3 AND c.webauthn_id = $4
  AND (NOT $5 OR c.discoverable IS DISTINCT FROM false)
  AND c.kind = 'webauthn' AND c.state = 'Active' AND i.state = 'Verified'
  AND a.state = 'Active' AND app.state = 'Active' AND g.state = 'Granted'
FOR UPDATE OF c FOR SHARE OF i, a, app, g";

/// An active credential bound to the user in this namespace, locked for update.
struct Binding {
    id: Uuid,
    identity: Uuid,
    key: Passkey,
    count: i64,
}

async fn binding(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    user: Uuid,
    raw_id: &[u8],
    discoverable: bool,
) -> Result<Option<Binding>, Error> {
    let row: Option<(Uuid, Uuid, String, i64)> = sqlx::query_as(BINDING)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user)
        .bind(raw_id)
        .bind(discoverable)
        .fetch_optional(&mut **tx)
        .await?;
    let Some((id, identity, key, count)) = row else { return Ok(None) };
    let key = serde_json::from_str(&key).map_err(|_| refused())?;
    Ok(Some(Binding { id, identity, key, count }))
}

/// Accepts a user-verified assertion whose counter advanced, saving the new
/// counter. A counter regression is audited; anything else is refused quietly.
async fn accept(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    user: Uuid,
    binding: Binding,
    outcome: Result<AuthenticationResult, WebauthnError>,
) -> Result<bool, Error> {
    let regressed = match outcome {
        Ok(result) if result.user_verified() => {
            if counter_valid(binding.count, i64::from(result.counter())) {
                save_counter(tx, binding.id, binding.key, &result).await?;
                return Ok(true);
            }
            true
        }
        Err(WebauthnError::CredentialPossibleCompromise) => true,
        Ok(_) | Err(_) => false,
    };
    if regressed {
        event(tx, scope, user, binding.id, "PasskeyCounterRegression").await?;
    }
    Ok(false)
}

/// Consumes a ceremony and authenticates its discoverable credential.
///
/// # Errors
///
/// Rejects invalid, expired or reused ceremonies and inactive credentials.
#[allow(clippy::needless_pass_by_value)]
pub async fn finish_login(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    ttl: SessionTtl,
    ceremony: &str,
    assertion: Value,
) -> Result<LoginResult, Error> {
    let token: SessionToken = ceremony.parse().map_err(|_| refused())?;
    let state: String = sqlx::query_scalar(TAKE)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(&token.digest().as_bytes()[..])
        .fetch_optional(pool)
        .await?
        .ok_or_else(refused)?;
    let state = serde_json::from_str(&state).map_err(|_| refused())?;
    let assertion = serde_json::from_value(assertion).map_err(|_| refused())?;
    let (user, raw_id) =
        rp.identify_discoverable_authentication(&assertion).map_err(|_| refused())?;
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE id = $1 FOR UPDATE")
        .bind(user)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(refused)?;
    let binding = binding(&mut tx, scope, user, raw_id, true).await?.ok_or_else(refused)?;
    let (id, identity) = (binding.id, binding.identity);
    let outcome = rp.finish_discoverable_authentication_v2(&assertion, state, &binding.key);
    if !accept(&mut tx, scope, user, binding, outcome).await? {
        tx.commit().await?;
        return Err(refused());
    }
    event(&mut tx, scope, user, id, "PasskeyLogin").await?;
    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    let (session_id, expiry): (Uuid, jiff_sqlx::Timestamp) = sqlx::query_as(ISSUE_SESSION_SQL)
        .bind(user)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(crate::machines::session::SessionState::Issued)
        .bind(ttl.as_secs())
        .bind(&token.digest().as_bytes()[..])
        .bind(id)
        .bind(identity)
        .bind(["hwk"])
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(LoginResult {
        session_id,
        user_id: user,
        expires_at: expiry.to_jiff(),
        token,
        identity_verified: true,
    })
}

const fn counter_valid(previous: i64, next: i64) -> bool {
    (previous == 0 && next == 0) || next > previous
}

async fn save_counter(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    mut key: Passkey,
    result: &AuthenticationResult,
) -> Result<(), Error> {
    key.update_credential(result);
    sqlx::query(
        "UPDATE credentials SET passkey = $2::text::jsonb, sign_count = $3, backup_eligible = $4,
        backup_state = $5, last_used_at = clock_timestamp(), updated_at = clock_timestamp()
        WHERE id = $1",
    )
    .bind(id)
    .bind(encode(&key)?)
    .bind(i64::from(result.counter()))
    .bind(result.backup_eligible())
    .bind(result.backup_state())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn event(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    user: Uuid,
    id: Uuid,
    kind: &str,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO events (org_id, app_id, actor_type, actor_id, subject_type,
        subject_id, event_type, user_id) VALUES ($1, $2, 'user', $3, 'credential', $4, $5, $3)",
    )
    .bind(scope.org_id)
    .bind(scope.app_id)
    .bind(user)
    .bind(id)
    .bind(kind)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
