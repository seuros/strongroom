use sqlx::PgPool;
use uuid::Uuid;

use super::{event, refused};
use crate::Error;
use crate::auth::oidc::{StepUp, session::lock_member};
use crate::auth::session::{SessionScope, SessionToken};

const REMOVE: &str = "\
WITH removed AS (
    UPDATE credentials c SET state = 'Revoked', updated_at = clock_timestamp()
    FROM identities i WHERE c.id = $1 AND c.user_id = $2 AND c.identity_id = i.id
      AND i.org_id = $3 AND c.kind = 'webauthn' AND c.state = 'Active'
      AND has_other_login($2, $3, c.id) RETURNING c.id
), ended AS (
    UPDATE sessions s SET state = 'Revoked', updated_at = clock_timestamp()
    FROM removed r WHERE s.credential_id = r.id AND s.state IN ('Issued', 'Rotated')
    RETURNING s.id, s.org_id, s.app_id, s.user_id, s.identity_id
), logged AS (
    INSERT INTO events (org_id, app_id, actor_type, actor_id, subject_type, subject_id,
                        event_type, user_id, identity_id)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Revoke', user_id, identity_id FROM ended
), recovery AS (
    UPDATE credentials SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $2 AND kind = 'recovery_code' AND state = 'Active'
      AND EXISTS (SELECT 1 FROM removed)
      AND NOT EXISTS (SELECT 1 FROM credentials WHERE user_id = $2 AND id <> $1
                      AND state = 'Active' AND kind IN ('totp', 'webauthn'))
)
SELECT id FROM removed";

/// Removes a passkey without removing the last primary credential.
///
/// # Errors
///
/// Refuses invalid proofs, foreign keys and removal of the last primary login.
pub async fn remove(
    pool: &PgPool,
    scope: SessionScope,
    member: &SessionToken,
    id: Uuid,
    proof: StepUp<'_>,
) -> Result<(), Error> {
    let (mut tx, user) = lock_member(pool, scope, member, proof).await?;
    sqlx::query_scalar::<_, Uuid>(REMOVE)
        .bind(id)
        .bind(user)
        .bind(scope.org_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(refused)?;
    event(&mut tx, scope, user, id, "PasskeyRemoved").await?;
    tx.commit().await?;
    Ok(())
}
