//! Ends everything a revoked login or second factor still vouches for.

use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Who revoked the credential, recorded on each session's `Revoke` event.
#[derive(Clone, Copy)]
pub(super) enum Actor {
    Member,
    Operator,
}

const END_SESSIONS: &str = "\
WITH ended AS (
    UPDATE sessions SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE user_id = $1 AND state IN ('Issued', 'Rotated')
      AND (credential_id = $2 OR factor_credential_id = $2)
    RETURNING id, org_id, app_id, user_id, identity_id
), logged AS (
    INSERT INTO events (org_id, app_id, actor_type, actor_id, subject_type, subject_id,
                        event_type, at, user_id, identity_id, meta)
    SELECT org_id, app_id, CASE WHEN $3 THEN 'operator' ELSE 'user' END,
           CASE WHEN $3 THEN NULL ELSE user_id END, 'session', id, 'Revoke',
           clock_timestamp(), user_id, identity_id,
           CASE WHEN $3 THEN '{\"reason\":\"operator\"}'::jsonb END
    FROM ended
)
SELECT count(*) FROM ended";

const END_CHALLENGES: &str = "\
UPDATE tokens SET state = 'Revoked', updated_at = clock_timestamp()
WHERE user_id = $1 AND mfa_credential_id = $2 AND kind = 'mfa_challenge' AND state = 'Issued'";

/// Revokes the sessions the credential issued or answered the second factor
/// for, and the login challenges it opened. Returns the sessions ended.
///
/// The caller holds the user row `FOR UPDATE`. A rotation in flight inserts
/// its successor under the foreign key's `FOR KEY SHARE` on that row, so the
/// caller's lock waits for it to commit and this statement sees the successor.
pub(super) async fn end_credential(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
    credential: Uuid,
    actor: Actor,
) -> Result<i64, sqlx::Error> {
    let ended: i64 = sqlx::query_scalar(END_SESSIONS)
        .bind(user)
        .bind(credential)
        .bind(matches!(actor, Actor::Operator))
        .fetch_one(&mut **tx)
        .await?;
    sqlx::query(END_CHALLENGES).bind(user).bind(credential).execute(&mut **tx).await?;
    Ok(ended)
}
