//! Devices: where a member signs in, as the application declares it.
//!
//! A device is a label for a "your devices" page and a handle to sign one out
//! everywhere. Its identifier is client-supplied and unauthenticated, so it is
//! never a reason to trust a sign-in. A hardware key is a credential, not a
//! device.

use jiff::Timestamp;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use super::account_control::{AccountControlError, MEMBER_SQL};
use super::session::SessionScope;
use crate::domain::device::{DeviceDeclaration, DeviceKind, text_valid};

/// One active device of a user in a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub device_id: Uuid,
    /// The application's own identifier, as declared at sign-in.
    pub external_id: String,
    pub label: String,
    pub kind: DeviceKind,
    pub created_at: Timestamp,
    /// The last sign-in that declared it.
    pub last_seen_at: Timestamp,
    /// Live sessions linked to it.
    pub sessions: u64,
    /// Live delegated grants issued to it.
    pub grants: u64,
}

#[derive(FromRow)]
struct DeviceRow {
    device_id: Uuid,
    external_id: String,
    label: String,
    kind: String,
    created_at: jiff_sqlx::Timestamp,
    last_seen_at: jiff_sqlx::Timestamp,
    sessions: i64,
    grants: i64,
}

/// What revoking a device ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceRevocation {
    /// `false` for an unknown or foreign device, or one revoked already.
    pub revoked: bool,
    pub revoked_sessions: u64,
    pub revoked_grants: u64,
}

const LINK_SQL: &str = "\
UPDATE sessions s
SET device_id = declare_device(s.org_id, s.app_id, s.user_id, $2, $3, $4::device_kind)
WHERE s.id = $1 AND s.device_id IS NULL AND s.state = 'Issued'
RETURNING s.device_id";
const DEVICES_SQL: &str = "\
SELECT device_id, external_id, label, kind, created_at, last_seen_at, sessions, grants
FROM list_user_devices($1, $2, $3)";
const RENAME_SQL: &str = "SELECT rename_device($1, $2, $3, $4, $5)";
const REVOKE_SQL: &str =
    "SELECT revoked, revoked_sessions, revoked_grants FROM revoke_device($1, $2, $3, $4)";

/// Links the session a login just issued to the device the application
/// declared, creating the device on first sight.
///
/// `None` leaves the session unlinked: the device was revoked, or the user
/// already has 100 active devices in the app. The sign-in stands either way.
///
/// # Errors
///
/// Returns [`crate::Error::Db`] when the statement fails.
pub async fn link_device(
    pool: &PgPool,
    session_id: Uuid,
    device: &DeviceDeclaration<'_>,
) -> Result<Option<Uuid>, crate::Error> {
    let linked: Option<Option<Uuid>> = sqlx::query_scalar(LINK_SQL)
        .bind(session_id)
        .bind(device.external_id())
        .bind(device.label())
        .bind(device.kind().as_str())
        .fetch_optional(pool)
        .await?;
    Ok(linked.flatten())
}

async fn member(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<(), AccountControlError> {
    let member: bool = sqlx::query_scalar(MEMBER_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(crate::Error::from)?;
    member.then_some(()).ok_or(AccountControlError::NotFound)
}

/// The active devices of `user_id` in `scope`'s org and app, most recently
/// seen first, at most 100. Reads only.
///
/// # Errors
///
/// [`AccountControlError::NotFound`] for a user outside the namespace, or
/// [`AccountControlError::Core`] on database failure.
pub async fn list_devices(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
) -> Result<Vec<Device>, AccountControlError> {
    member(pool, scope, user_id).await?;
    let rows: Vec<DeviceRow> = sqlx::query_as(DEVICES_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .fetch_all(pool)
        .await
        .map_err(crate::Error::from)?;
    rows.into_iter()
        .map(|row| {
            Ok(Device {
                device_id: row.device_id,
                external_id: row.external_id,
                label: row.label,
                kind: row.kind.parse().map_err(|_| {
                    crate::Error::from(sqlx::Error::Decode("unknown device kind".into()))
                })?,
                created_at: row.created_at.to_jiff(),
                last_seen_at: row.last_seen_at.to_jiff(),
                sessions: row.sessions.cast_unsigned(),
                grants: row.grants.cast_unsigned(),
            })
        })
        .collect()
}

/// Gives an active device another label. Whether it changed: an unknown,
/// foreign or revoked device, or the label it already has, is `false`.
///
/// # Errors
///
/// [`AccountControlError::InvalidLabel`] for an empty, oversized or
/// control-character label; [`AccountControlError::NotFound`] for a user
/// outside the namespace; [`AccountControlError::Core`] on database failure.
pub async fn rename_device(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    device_id: Uuid,
    label: &str,
) -> Result<bool, AccountControlError> {
    if !text_valid(label) {
        return Err(AccountControlError::InvalidLabel);
    }
    member(pool, scope, user_id).await?;
    let changed: bool = sqlx::query_scalar(RENAME_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .bind(device_id)
        .bind(label)
        .fetch_one(pool)
        .await
        .map_err(crate::Error::from)?;
    Ok(changed)
}

/// Revokes a device for good: its sessions, the delegated grants issued to it
/// and its pending codes end with it, in one transaction. The same identifier
/// is never linked again.
///
/// # Errors
///
/// [`AccountControlError::NotFound`] for a user outside the namespace, or
/// [`AccountControlError::Core`] on database failure, `lock_not_available`
/// included while one of its sessions is being rotated or logged out: retry.
pub async fn revoke_device(
    pool: &PgPool,
    scope: SessionScope,
    user_id: Uuid,
    device_id: Uuid,
) -> Result<DeviceRevocation, AccountControlError> {
    member(pool, scope, user_id).await?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await
        .map_err(crate::Error::from)?;
    let (revoked, sessions, grants): (bool, i64, i64) = sqlx::query_as(REVOKE_SQL)
        .bind(scope.org_id)
        .bind(scope.app_id)
        .bind(user_id)
        .bind(device_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(crate::Error::from)?;
    tx.commit().await.map_err(crate::Error::from)?;
    Ok(DeviceRevocation {
        revoked,
        revoked_sessions: sessions.cast_unsigned(),
        revoked_grants: grants.cast_unsigned(),
    })
}
