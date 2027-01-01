use serde_json::Value;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
use webauthn_rs::prelude::{Passkey, PublicKeyCredential, Webauthn};

use super::{Ceremony, accept, binding, encode, event, refused};
use crate::Error;
use crate::auth::session::{SessionScope, SessionToken};

pub(in crate::auth) async fn begin_factor(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    rp: &Webauthn,
    user: Uuid,
    identity: Uuid,
    parent: Uuid,
) -> Result<Ceremony, Error> {
    begin_bound(tx, scope, rp, user, identity, parent, false).await
}

pub(super) async fn begin_bound(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    rp: &Webauthn,
    user: Uuid,
    identity: Uuid,
    parent: Uuid,
    step_up: bool,
) -> Result<Ceremony, Error> {
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT c.passkey::text FROM credentials c JOIN identities i ON i.id = c.identity_id
         WHERE c.user_id = $1 AND i.org_id = $2 AND i.state = 'Verified'
           AND c.kind = 'webauthn' AND c.state = 'Active' ORDER BY c.id LIMIT $3",
    )
    .bind(user)
    .bind(scope.org_id)
    .bind(super::registration::MAX_PASSKEYS)
    .fetch_all(&mut **tx)
    .await?;
    let keys: Vec<Passkey> = keys
        .iter()
        .map(|key| serde_json::from_str(key))
        .collect::<Result<_, _>>()
        .map_err(|_| refused())?;
    if keys.is_empty() {
        return Err(refused());
    }
    let (options, state) = rp.start_passkey_authentication(&keys).map_err(|_| refused())?;
    let token = SessionToken::generate().map_err(|_| Error::SessionTokenGeneration)?;
    sqlx::query("DELETE FROM tokens WHERE CASE WHEN $2 THEN step_up_session_id ELSE parent_challenge_id END = $1")
        .bind(parent)
        .bind(step_up)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO tokens (org_id, app_id, user_id, identity_id, kind, state, token_digest,
                            expires_at, ceremony_state, parent_challenge_id, step_up_session_id)
         SELECT $1, $2, $3, $4, 'webauthn_authentication', 'Issued', $5,
                CASE WHEN $8 THEN clock_timestamp() + interval '5 minutes'
                     ELSE (SELECT expires_at FROM tokens WHERE id = $7) END,
                $6::text::jsonb, CASE WHEN NOT $8 THEN $7 END, CASE WHEN $8 THEN $7 END",
    )
    .bind(scope.org_id)
    .bind(scope.app_id)
    .bind(user)
    .bind(identity)
    .bind(&token.digest().as_bytes()[..])
    .bind(encode(&state)?)
    .bind(parent)
    .bind(step_up)
    .execute(&mut **tx)
    .await?;
    Ceremony::new(&token, options)
}

pub(in crate::auth) async fn prove_factor(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    rp: &Webauthn,
    user: Uuid,
    parent: Uuid,
    ceremony: &str,
    assertion: &Value,
) -> Result<Option<Uuid>, Error> {
    prove_bound(tx, scope, rp, user, parent, ceremony, assertion, false).await
}

#[allow(clippy::too_many_arguments)]
pub(in crate::auth) async fn prove_bound(
    tx: &mut Transaction<'_, Postgres>,
    scope: SessionScope,
    rp: &Webauthn,
    user: Uuid,
    parent: Uuid,
    ceremony: &str,
    assertion: &Value,
    step_up: bool,
) -> Result<Option<Uuid>, Error> {
    let Ok(token) = ceremony.parse::<SessionToken>() else { return Ok(None) };
    let state: Option<String> = sqlx::query_scalar(
        "WITH prior AS MATERIALIZED (
            SELECT id, ceremony_state FROM tokens WHERE token_digest = $1
              AND CASE WHEN $4 THEN step_up_session_id ELSE parent_challenge_id END = $2
              AND user_id = $3 AND state = 'Issued'
              AND expires_at > clock_timestamp() FOR UPDATE
         )
         UPDATE tokens t SET state = 'Consumed', consumed_at = clock_timestamp(),
             updated_at = clock_timestamp(), ceremony_state = NULL
         FROM prior p WHERE t.id = p.id RETURNING p.ceremony_state::text",
    )
    .bind(&token.digest().as_bytes()[..])
    .bind(parent)
    .bind(user)
    .bind(step_up)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(state) = state else { return Ok(None) };
    let Ok(assertion) = serde_json::from_value::<PublicKeyCredential>(assertion.clone()) else {
        return Ok(None);
    };
    let Some(binding) = binding(tx, scope, user, assertion.get_credential_id(), false).await?
    else {
        return Ok(None);
    };
    let id = binding.id;
    let state = serde_json::from_str(&state).map_err(|_| refused())?;
    let outcome = rp.finish_passkey_authentication(&assertion, &state);
    if !accept(tx, scope, user, binding, outcome).await? {
        return Ok(None);
    }
    event(tx, scope, user, id, "PasskeyUsedAsFactor").await?;
    Ok(Some(id))
}
