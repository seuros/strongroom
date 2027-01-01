//! Devices against a real schema: what a sign-in links, what a successor
//! keeps, and what revoking a device ends.

use super::*;
use strongroom_core::auth::account_control::{AccountControlError, list_sessions};
use strongroom_core::auth::delegation::{
    CodeIssue, CodeRequest, Introspection, introspect, issue_code,
};
use strongroom_core::auth::device::{
    DeviceRevocation, link_device, list_devices, rename_device, revoke_device,
};
use strongroom_core::auth::password_change::{PasswordChange, change_password};
use strongroom_core::auth::session::load_session_in_scope;
use strongroom_core::config::PasswordPolicy;
use strongroom_core::domain::device::{DeviceDeclaration, DeviceKind};

use super::delegation::{RESOURCE, client, code_request, exchange, issued, live, policy, redeem};
use super::registration::scope;

fn phone() -> DeviceDeclaration<'static> {
    DeviceDeclaration::new("phone-1", "Pixel 9", DeviceKind::Native).expect("device")
}

fn laptop() -> DeviceDeclaration<'static> {
    DeviceDeclaration::new("laptop-1", "Work laptop", DeviceKind::Browser).expect("device")
}

/// A fresh sign-in linked to `device`.
async fn sign_in(pool: &PgPool, device: &DeviceDeclaration<'_>) -> (LoginResult, Uuid) {
    let login = issue(pool).await;
    let id = link_device(pool, login.session_id, device).await.expect("link").expect("linked");
    (login, id)
}

async fn device_of(pool: &PgPool, token: &SessionToken) -> Option<Uuid> {
    load_session_in_scope(pool, token, scope(0)).await.expect("session").device_id
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_sign_in_links_its_device_and_every_successor_keeps_it() {
    let (pool, schema) = seeded_database("devlink").await;
    let (first, device) = sign_in(&pool, &phone()).await;
    assert_eq!(device_of(&pool, &first.token).await, Some(device));
    assert_eq!(
        link_device(&pool, first.session_id, &laptop()).await.expect("relink"),
        None,
        "a linked session is not moved"
    );

    let renamed = DeviceDeclaration::new("phone-1", "Another label", DeviceKind::Cli).expect("d");
    let (second, again) = sign_in(&pool, &renamed).await;
    assert_eq!(again, device, "one device per identifier");
    let unlinked = issue(&pool).await;
    assert_eq!(device_of(&pool, &unlinked.token).await, None);

    let devices = list_devices(&pool, scope(0), USER).await.expect("devices");
    assert_eq!(devices.len(), 1);
    let listed = &devices[0];
    assert_eq!(
        (listed.device_id, listed.external_id.as_str(), listed.label.as_str(), listed.kind),
        (device, "phone-1", "Pixel 9", DeviceKind::Native),
        "the first declaration names the device"
    );
    assert_eq!((listed.sessions, listed.grants), (2, 0));
    assert!(listed.last_seen_at > listed.created_at);

    let successor = rotated(rotate_session(&pool, &first.token, sessions()).await.expect("rotate"));
    assert_eq!(successor.session.device_id, Some(device));
    assert_eq!(device_of(&pool, &successor.token).await, Some(device));
    let change =
        PasswordChange { current_password: "password123", new_password: "another horse battery" };
    let changed = change_password(
        &pool,
        scope(0),
        &second.token,
        change,
        sessions(),
        &PasswordPolicy::default(),
    )
    .await
    .expect("password change");
    assert_eq!(changed.session.device_id, Some(device));
    assert_eq!(
        device_of(&pool, &changed.token).await,
        Some(device),
        "a new credential, same device"
    );

    let listed = list_sessions(&pool, scope(0), USER).await.expect("sessions");
    assert!(listed.iter().any(|session| session.device_id == Some(device)));
    let declared: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE event_type = 'DeviceDeclared'")
            .fetch_one(&pool)
            .await
            .expect("events");
    assert_eq!(declared, 1);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn revoking_a_device_ends_its_sessions_and_grants_and_nothing_else() {
    let (pool, schema) = seeded_database("devrevoke").await;
    let (on_phone, phone_id) = sign_in(&pool, &phone()).await;
    let (on_laptop, laptop_id) = sign_in(&pool, &laptop()).await;
    let client_id = client(&pool).await;
    let for_device = |device| CodeRequest {
        client_device_id: Some(device),
        ..code_request(&on_laptop.token, client_id)
    };
    let mut grants = Vec::new();
    for device in [phone_id, laptop_id] {
        let CodeIssue::Issued(code) =
            issue_code(&pool, scope(0), &policy(), for_device(device)).await.expect("code")
        else {
            panic!("expected a code");
        };
        grants.push(issued(exchange(&pool, redeem(client_id, &code.code.expose())).await));
    }
    let Introspection::Grant(seen) =
        introspect(&pool, scope(0), &policy(), &grants[0].access_token.expose(), RESOURCE)
            .await
            .expect("introspect")
    else {
        panic!("expected a live grant");
    };
    assert_eq!(
        seen.device_id,
        Some(phone_id),
        "the device that received it, not the consenting one"
    );
    let CodeIssue::Issued(pending) =
        issue_code(&pool, scope(0), &policy(), for_device(phone_id)).await.expect("code")
    else {
        panic!("expected a code");
    };
    assert_matches!(
        issue_code(&pool, scope(0), &policy(), for_device(Uuid::from_u128(9))).await.expect("code"),
        CodeIssue::InvalidDevice
    );

    assert!(rename_device(&pool, scope(0), USER, phone_id, "Old phone").await.expect("rename"));
    assert!(!rename_device(&pool, scope(0), USER, phone_id, "Old phone").await.expect("same"));
    assert_matches!(
        rename_device(&pool, scope(0), USER, phone_id, "").await,
        Err(AccountControlError::InvalidLabel)
    );
    let stranger = Uuid::from_u128(0xdead);
    assert_matches!(
        revoke_device(&pool, scope(0), stranger, phone_id).await,
        Err(AccountControlError::NotFound)
    );
    assert_eq!(
        revoke_device(&pool, scope(0), USER, Uuid::from_u128(9)).await.expect("unknown"),
        DeviceRevocation::default()
    );

    assert_eq!(
        revoke_device(&pool, scope(0), USER, phone_id).await.expect("revoke"),
        DeviceRevocation { revoked: true, revoked_sessions: 1, revoked_grants: 1 }
    );
    assert_matches!(
        load_session(&pool, &on_phone.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    assert!(!live(&pool, scope(0), &grants[0].access_token.expose()).await);
    assert_matches!(
        exchange(&pool, redeem(client_id, &pending.code.expose())).await,
        strongroom_core::auth::delegation::Exchange::InvalidGrant,
        "a pending code dies with its device"
    );
    assert_eq!(device_of(&pool, &on_laptop.token).await, Some(laptop_id));
    assert!(live(&pool, scope(0), &grants[1].access_token.expose()).await);
    let reason: String =
        sqlx::query_scalar("SELECT revoke_reason FROM delegated_grants WHERE id = $1")
            .bind(grants[0].grant_id)
            .fetch_one(&pool)
            .await
            .expect("grant");
    assert_eq!(reason, "device");

    assert_eq!(
        revoke_device(&pool, scope(0), USER, phone_id).await.expect("again"),
        DeviceRevocation::default(),
        "revocation is final and idempotent"
    );
    let back = issue(&pool).await;
    assert_eq!(link_device(&pool, back.session_id, &phone()).await.expect("link"), None);
    assert_eq!(device_of(&pool, &back.token).await, None, "signed in, but not on a revoked device");
    let devices = list_devices(&pool, scope(0), USER).await.expect("devices");
    assert_eq!(devices.iter().map(|device| device.device_id).collect::<Vec<_>>(), [laptop_id]);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_hundred_and_first_device_is_not_linked() {
    let (pool, schema) = seeded_database("devcap").await;
    sqlx::query(
        "INSERT INTO devices (org_id, app_id, user_id, external_id, label, kind)
         SELECT $1, $2, $3, 'bulk-' || n, 'Bulk', 'other' FROM generate_series(1, 100) n",
    )
    .bind(ORG)
    .bind(APP)
    .bind(USER)
    .execute(&pool)
    .await
    .expect("devices");
    let login = issue(&pool).await;
    assert_eq!(link_device(&pool, login.session_id, &phone()).await.expect("link"), None);
    let known = DeviceDeclaration::new("bulk-7", "Bulk", DeviceKind::Other).expect("device");
    assert!(link_device(&pool, login.session_id, &known).await.expect("link").is_some());
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn retention_deletes_revoked_and_abandoned_devices_only() {
    use strongroom_core::config::RetentionConfig;
    use strongroom_core::db::prune::{DelegationRetention, prune};

    let (pool, schema) = seeded_database("devprune").await;
    let (_, gone) = sign_in(&pool, &phone()).await;
    let (kept, live) = sign_in(&pool, &laptop()).await;
    let idle = DeviceDeclaration::new("tablet-1", "Tablet", DeviceKind::Native).expect("device");
    let (on_idle, abandoned) = sign_in(&pool, &idle).await;
    assert!(revoke_session(&pool, &on_idle.token).await.expect("logout"));
    revoke_device(&pool, scope(0), USER, gone).await.expect("revoke");
    let delegation = DelegationRetention::default();
    let sweep = || prune(&pool, RetentionConfig::default(), &delegation, 100);
    assert_eq!(sweep().await.expect("sweep").devices, 0, "nothing is old enough yet");

    sqlx::query(
        "UPDATE devices SET last_seen_at = last_seen_at - interval '10 years',
             revoked_at = revoked_at - interval '10 years'",
    )
    .execute(&pool)
    .await
    .expect("age");
    assert_eq!(sweep().await.expect("sweep").devices, 2);
    let left: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM devices").fetch_all(&pool).await.expect("devices");
    assert_eq!(left, [live], "a device with a live session stays, however long unseen");
    assert_eq!(device_of(&pool, &kept.token).await, Some(live));
    let _ = abandoned;
    cleanup(&pool, &schema).await;
}
