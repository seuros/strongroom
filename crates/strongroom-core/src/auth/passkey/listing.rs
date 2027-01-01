use jiff::Timestamp;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::registration::MAX_PASSKEYS;
use crate::auth::account_control::{AccountControlError, member};
use crate::auth::session::SessionScope;

/// One active passkey or security key of a member, for a "your keys" page.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RegisteredPasskey {
    pub credential_id: Uuid,
    /// Member-chosen text.
    pub label: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
    /// A second factor and step-up proof only: it never signs in alone.
    pub second_factor_only: bool,
    /// Whether the authenticator may sync the credential to other devices.
    pub backup_eligible: bool,
    /// Whether it is synced now.
    pub backed_up: bool,
    /// The authenticator model its attestation proved, when the namespace
    /// asked for one at registration.
    pub aaguid: Option<Uuid>,
}

#[derive(FromRow)]
struct Row {
    id: Uuid,
    label: String,
    created_at: jiff_sqlx::Timestamp,
    last_used_at: Option<jiff_sqlx::Timestamp>,
    second_factor_only: bool,
    backup_eligible: bool,
    backup_state: bool,
    aaguid: Option<Uuid>,
}

const LIST_SQL: &str = "\
SELECT c.id, c.label, c.created_at, c.last_used_at,
       c.discoverable IS FALSE AS second_factor_only,
       c.backup_eligible, c.backup_state, c.aaguid
FROM credentials c JOIN identities i ON i.id = c.identity_id AND i.user_id = c.user_id
WHERE c.user_id = $1 AND i.org_id = $2 AND i.state = 'Verified'
  AND c.kind = 'webauthn' AND c.state = 'Active'
ORDER BY c.id LIMIT $3";

/// The active passkeys of `user_id` in `scope`'s org, oldest first, at most
/// 64. Reads only.
///
/// # Errors
///
/// [`AccountControlError::NotFound`] for a user outside the namespace;
/// [`AccountControlError::Core`] on database failure.
pub async fn list(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<Vec<RegisteredPasskey>, AccountControlError> {
    member(pool, scope, user_id).await?;
    let rows: Vec<Row> = sqlx::query_as(LIST_SQL)
        .bind(user_id)
        .bind(scope.org_id)
        .bind(MAX_PASSKEYS)
        .fetch_all(pool)
        .await
        .map_err(crate::Error::from)?;
    Ok(rows
        .into_iter()
        .map(|row| RegisteredPasskey {
            credential_id: row.id,
            label: row.label,
            created_at: row.created_at.to_jiff(),
            last_used_at: row.last_used_at.map(jiff_sqlx::Timestamp::to_jiff),
            second_factor_only: row.second_factor_only,
            backup_eligible: row.backup_eligible,
            backed_up: row.backup_state,
            aaguid: row.aaguid,
        })
        .collect())
}
