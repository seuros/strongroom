use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;
use webauthn_rs::prelude::{PasskeyRegistration, RegisterPublicKeyCredential, Webauthn};

use super::{Ceremony, event, refused};
use crate::Error;
use crate::auth::oidc::{StepUp, session::lock_member};
use crate::auth::session::{SessionScope, SessionToken};

/// Starts registration after step-up. Only the browser options and handle leave
/// the server.
///
/// # Errors
///
/// Refuses invalid sessions or step-up proofs and propagates storage failures.
pub async fn begin_registration(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    member: &SessionToken,
    proof: StepUp<'_>,
) -> Result<Ceremony, Error> {
    begin_registration_named(pool, scope, rp, member, proof, None).await
}

/// Starts registration with an optional user-facing display name.
///
/// # Errors
///
/// Refuses malformed names and invalid sessions or proofs.
pub async fn begin_registration_named(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    member: &SessionToken,
    proof: StepUp<'_>,
    display_name: Option<&str>,
) -> Result<Ceremony, Error> {
    if !display_name.is_none_or(display_name_valid) {
        return Err(refused());
    }
    let (mut tx, user) = lock_member(pool, scope, member, proof).await?;
    let ids: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT c.webauthn_id FROM credentials c JOIN identities i ON i.id = c.identity_id
         WHERE c.user_id = $1 AND i.org_id = $2 AND c.kind = 'webauthn'",
    )
    .bind(user)
    .bind(scope.org_id)
    .fetch_all(&mut *tx)
    .await?;
    let name: String = sqlx::query_scalar(
        "SELECT i.value FROM identities i JOIN sessions s ON s.user_id = i.user_id AND s.org_id = i.org_id
         WHERE s.token_digest = $1 AND (i.id = s.identity_id OR i.state = 'Verified')
         ORDER BY (i.kind = 'email') DESC, (i.id = s.identity_id) DESC, i.id LIMIT 1",
    ).bind(&member.digest().as_bytes()[..]).fetch_one(&mut *tx).await?;
    let (options, state) = rp
        .start_passkey_registration(user, &name, display_name.unwrap_or(&name), Some(ids))
        .map_err(|_| refused())?;
    let mut options = serde_json::to_value(options).map_err(|_| refused())?;
    // Residency is a browser request, not a signed registration property.
    // Primary login checks the user handle in the discoverable ceremony.
    options["publicKey"]["authenticatorSelection"]["residentKey"] = "required".into();
    options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = true.into();
    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO tokens (org_id, app_id, user_id, identity_id, kind, state, token_digest,
                             expires_at, ceremony_state)
         SELECT org_id, app_id, user_id, identity_id, 'webauthn_registration', 'Issued', $2,
                clock_timestamp() + interval '5 minutes', $3::text::jsonb
         FROM sessions WHERE token_digest = $1 RETURNING id",
    )
    .bind(&member.digest().as_bytes()[..])
    .bind(&token.digest().as_bytes()[..])
    .bind(serde_json::to_string(&state).map_err(|_| refused())?)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Ceremony { ceremony: token.expose(), options })
}

/// Finishes a registration started by the same member in the same namespace.
///
/// # Errors
///
/// Refuses expired, consumed or invalid ceremonies and duplicate credentials.
pub async fn finish_registration(
    pool: &PgPool,
    scope: SessionScope,
    rp: &Webauthn,
    member: &SessionToken,
    ceremony: &str,
    attestation: &Value,
    label: &str,
) -> Result<(Uuid, crate::auth::mfa::RecoveryCodes), Error> {
    if label.trim().is_empty() || label.len() > 128 || label.chars().any(char::is_control) {
        return Err(refused());
    }
    let token: SessionToken = ceremony.parse().map_err(|_| refused())?;
    let digest = member.digest();
    let mut tx = pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED").await?;
    let user: Uuid = sqlx::query_scalar(
        "SELECT u.id FROM users u JOIN sessions s ON s.user_id = u.id
         WHERE s.token_digest = $1 FOR UPDATE OF u",
    )
    .bind(&digest.as_bytes()[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(refused)?;
    let row: (Uuid, String) = sqlx::query_as(
        "WITH prior AS MATERIALIZED (
            SELECT t.id, t.identity_id, t.ceremony_state
            FROM tokens t JOIN session_context($1, $2) s
              ON s.user_id = t.user_id AND s.org_id = t.org_id AND s.app_id = t.app_id
            WHERE t.org_id = $3 AND t.app_id = $4 AND t.token_digest = $5
              AND t.kind = 'webauthn_registration' AND t.state = 'Issued'
              AND t.expires_at > clock_timestamp()
            FOR UPDATE OF t
         )
         UPDATE tokens t SET state = 'Consumed', consumed_at = clock_timestamp(),
             updated_at = clock_timestamp(), ceremony_state = NULL
         FROM prior p WHERE t.id = p.id RETURNING p.identity_id, p.ceremony_state::text",
    )
    .bind(&digest.as_bytes()[..])
    .bind(scope.unverified_grace.as_secs())
    .bind(scope.org_id)
    .bind(scope.app_id)
    .bind(&token.digest().as_bytes()[..])
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(refused)?;
    let state: PasskeyRegistration = serde_json::from_str(&row.1).map_err(|_| refused())?;
    let attestation: RegisterPublicKeyCredential =
        serde_json::from_value(attestation.clone()).map_err(|_| refused())?;
    let discoverable = attestation.extensions.cred_props.as_ref().and_then(|props| props.rk);
    let Ok(key) = rp.finish_passkey_registration(&attestation, &state) else {
        tx.commit().await?;
        return Err(refused());
    };
    let serialized = serde_json::to_string(&key).map_err(|_| refused())?;
    let identity: Uuid = sqlx::query_scalar(
        "INSERT INTO identities (org_id, user_id, kind, value, state)
         VALUES ($1, $2, 'webauthn', uuidv7()::text, 'Verified') RETURNING id",
    )
    .bind(scope.org_id)
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    let id = sqlx::query_scalar::<_, Uuid>(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash, passkey,
                                webauthn_id, sign_count, backup_eligible, backup_state, label, discoverable)
         SELECT $1, $2, 'webauthn', 'Active', '', saved, $4,
                (saved->'cred'->>'counter')::bigint,
                (saved->'cred'->>'backup_eligible')::boolean,
                (saved->'cred'->>'backup_state')::boolean, $5, $6
         FROM (SELECT $3::text::jsonb AS saved) payload
         ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(user)
    .bind(identity)
    .bind(serialized)
    .bind::<&[u8]>(key.cred_id().as_ref())
    .bind(label)
    .bind(discoverable)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        sqlx::query("DELETE FROM identities WHERE id = $1")
            .bind(identity)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(refused());
    };
    event(&mut tx, scope, user, id, "PasskeyRegistered").await?;
    let recovery =
        crate::auth::mfa::first_recovery_set(&mut tx, user, id).await.map_err(|err| match err {
            crate::auth::mfa::EnrollmentError::Db(error) => Error::from(error),
            _ => Error::SessionTokenGeneration,
        })?;
    tx.commit().await?;
    Ok((id, recovery))
}

/// Whether a member-supplied passkey display name is acceptable: non-blank,
/// at most 128 bytes, no control characters.
#[must_use]
pub fn display_name_valid(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}
