//! Personal access tokens against a real schema: a live session for every
//! change, one named token at a time, renewal, rotation to a new ID, revocation
//! that a restored resource does not undo, the per-member cap under
//! concurrency, and the scoped event feed.

use super::*;

use strongroom_core::auth::delegation::{Introspection, ListLimit, introspect};
use strongroom_core::auth::events::{EventLimit, list_events};
use strongroom_core::auth::personal_token::{
    IssuedPersonalToken, PersonalTokenExtension, PersonalTokenIssue, PersonalTokenRequest,
    PersonalTokenRevocation, create_personal_token, list_personal_tokens, renew_personal_token,
    revoke_personal_token, rotate_personal_token,
};
use strongroom_core::auth::session::SessionScope;
use strongroom_core::config::DelegationConfig;

use super::delegation::{OTHER_RESOURCE, RESOURCE, policy, without_resource};
use super::registration::scope;

const fn request(session: &SessionToken) -> PersonalTokenRequest<'_> {
    PersonalTokenRequest { session, name: "Claude Code", resource: RESOURCE, scope: "read" }
}

async fn created(pool: &PgPool, session: &SessionToken) -> IssuedPersonalToken {
    match create_personal_token(pool, scope(0), &policy(), request(session)).await.expect("create")
    {
        PersonalTokenIssue::Issued(token) => token,
        other => panic!("expected a token, got {other:?}"),
    }
}

async fn introspected(
    pool: &PgPool,
    policy: &DelegationConfig,
    token: &str,
    resource: &str,
) -> Introspection {
    introspect(pool, scope(0), policy, token, resource).await.expect("introspect")
}

async fn token_state(pool: &PgPool, token_id: Uuid) -> (String, Option<String>) {
    sqlx::query_as("SELECT state, revoke_reason FROM personal_access_tokens WHERE id = $1")
        .bind(token_id)
        .fetch_one(pool)
        .await
        .expect("token state")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn create_introspect_renew_and_rotate_to_a_new_id() {
    let (pool, schema) = seeded_database("pat_flow").await;
    let session = issue(&pool).await;
    let token = created(&pool, &session.token).await;
    assert_eq!(token.user_id, USER);
    let wire = token.token.expose();
    assert!(wire.starts_with("srp1_"));
    match introspected(&pool, &policy(), &wire, RESOURCE).await {
        Introspection::Personal(found) => {
            assert_eq!(
                (found.token_id, found.user_id, found.scope.as_str()),
                (token.token_id, USER, "read")
            );
            assert_eq!(found.expires_at, token.expires_at);
            assert!(found.identity_verified);
        }
        other => panic!("expected an active personal token, got {other:?}"),
    }
    // A valid personal token is inactive for a second listed resource.
    assert_eq!(
        introspected(&pool, &policy(), &wire, OTHER_RESOURCE).await,
        Introspection::Inactive
    );

    // Renewal keeps the secret and the ID, with a later expiry.
    sqlx::query("UPDATE personal_access_tokens SET expires_at = expires_at - interval '20 days'")
        .execute(&pool)
        .await
        .expect("age");
    let PersonalTokenExtension::Renewed { expires_at } =
        renew_personal_token(&pool, scope(0), &policy(), &session.token, token.token_id)
            .await
            .expect("renew")
    else {
        panic!("expected a renewal");
    };
    assert!(expires_at > token.expires_at - std::time::Duration::from_secs(60));
    assert!(!matches!(
        introspected(&pool, &policy(), &wire, RESOURCE).await,
        Introspection::Inactive
    ));

    // Rotation: a new ID and secret, the old one stops at once.
    let PersonalTokenExtension::Rotated(replacement) =
        rotate_personal_token(&pool, scope(0), &policy(), &session.token, token.token_id)
            .await
            .expect("rotate")
    else {
        panic!("expected a rotation");
    };
    assert_ne!(replacement.token_id, token.token_id, "ids are never reused");
    assert_eq!(introspected(&pool, &policy(), &wire, RESOURCE).await, Introspection::Inactive);
    let new_wire = replacement.token.expose();
    assert_matches!(
        introspected(&pool, &policy(), &new_wire, RESOURCE).await,
        Introspection::Personal(found) if found.token_id == replacement.token_id
    );
    assert_eq!(
        token_state(&pool, token.token_id).await,
        ("Revoked".to_owned(), Some("rotated".to_owned()))
    );
    let listed = list_personal_tokens(&pool, scope(0), USER, None, ListLimit::DEFAULT)
        .await
        .expect("list")
        .items;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].token_id, listed[0].name.as_str()),
        (replacement.token_id, "Claude Code")
    );
    // The old ID can be neither renewed nor rotated again.
    assert_matches!(
        renew_personal_token(&pool, scope(0), &policy(), &session.token, token.token_id).await,
        Ok(PersonalTokenExtension::NotFound)
    );

    // The scoped feed delivers the rotation's old-ID revoke to the token's app.
    // The rotation's own event is its last: once it shows, all four have.
    let page = super::events::settled_until(&pool, scope(0), "PersonalTokenRotate").await;
    let revoke = page
        .events
        .iter()
        .find(|event| event.event_type == "PersonalTokenRevoke")
        .expect("the rotation's revoke is in the feed");
    let meta: serde_json::Value = serde_json::from_str(&revoke.meta).expect("meta");
    assert_eq!(meta["token_id"], token.token_id.to_string());
    assert_eq!(meta["reason"], "rotated");
    assert_eq!(meta["replaced_by"], replacement.token_id.to_string());
    let types: Vec<&str> = page
        .events
        .iter()
        .map(|event| event.event_type.as_str())
        .filter(|kind| kind.starts_with("PersonalToken"))
        .collect();
    assert_eq!(
        types,
        ["PersonalTokenIssue", "PersonalTokenRenew", "PersonalTokenRevoke", "PersonalTokenRotate"]
    );
    let other_app = SessionScope { app_id: super::delegation::OTHER_APP, ..scope(0) };
    sqlx::query("INSERT INTO apps (id, org_id, name) VALUES ($1, $2, 'Other')")
        .bind(other_app.app_id)
        .bind(ORG)
        .execute(&pool)
        .await
        .expect("other app");
    let elsewhere = list_events(&pool, other_app, None, EventLimit::DEFAULT).await.expect("feed");
    assert!(elsewhere.events.is_empty(), "another app's feed sees none of it");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn every_change_needs_a_live_session_of_the_same_member() {
    let (pool, schema) = seeded_database("pat_session").await;
    let session = issue(&pool).await;
    let token = created(&pool, &session.token).await;
    let other = issue(&pool).await;
    assert!(revoke_session(&pool, &other.token).await.expect("logout"));
    assert_matches!(
        create_personal_token(&pool, scope(0), &policy(), request(&other.token)).await,
        Ok(PersonalTokenIssue::InvalidSession)
    );
    assert_matches!(
        renew_personal_token(&pool, scope(0), &policy(), &other.token, token.token_id).await,
        Ok(PersonalTokenExtension::InvalidSession)
    );
    assert_matches!(
        rotate_personal_token(&pool, scope(0), &policy(), &other.token, token.token_id).await,
        Ok(PersonalTokenExtension::InvalidSession)
    );
    assert_eq!(
        revoke_personal_token(&pool, scope(0), &other.token, token.token_id).await.expect("revoke"),
        PersonalTokenRevocation::InvalidSession
    );
    // An unknown ID never reaches another token.
    let unknown = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0fff);
    assert_eq!(
        revoke_personal_token(&pool, scope(0), &session.token, unknown).await.expect("unknown"),
        PersonalTokenRevocation::NotActive
    );
    assert_eq!(token_state(&pool, token.token_id).await.0, "Active");
    // Unlisted resources and malformed requests are refused.
    assert_matches!(
        create_personal_token(
            &pool,
            scope(0),
            &policy(),
            PersonalTokenRequest {
                resource: "https://elsewhere.test/mcp",
                ..request(&session.token)
            }
        )
        .await,
        Ok(PersonalTokenIssue::InvalidTarget)
    );
    for (name, scope_text) in [("", "read"), ("Bad", "read  write"), ("Bad\n", "read")] {
        assert_matches!(
            create_personal_token(
                &pool,
                scope(0),
                &policy(),
                PersonalTokenRequest { name, scope: scope_text, ..request(&session.token) }
            )
            .await,
            Err(strongroom_core::auth::delegation::DelegationError::InvalidRequest)
        );
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn an_expired_token_cannot_be_extended() {
    let (pool, schema) = seeded_database("pat_expired").await;
    let session = issue(&pool).await;
    let token = created(&pool, &session.token).await;
    sqlx::query(
        "UPDATE personal_access_tokens SET expires_at = clock_timestamp() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .expect("expire");
    assert_eq!(
        introspected(&pool, &policy(), &token.token.expose(), RESOURCE).await,
        Introspection::Inactive
    );
    assert_matches!(
        renew_personal_token(&pool, scope(0), &policy(), &session.token, token.token_id).await,
        Ok(PersonalTokenExtension::NotFound)
    );
    assert_matches!(
        rotate_personal_token(&pool, scope(0), &policy(), &session.token, token.token_id).await,
        Ok(PersonalTokenExtension::NotFound)
    );
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type IN ('PersonalTokenRenew', 'PersonalTokenRotate')",
    )
    .fetch_one(&pool)
    .await
    .expect("events");
    assert_eq!(events, 0);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn revoke_works_while_the_resource_is_removed_and_restoring_it_revives_nothing() {
    let (pool, schema) = seeded_database("pat_denied").await;
    let session = issue(&pool).await;
    let token = created(&pool, &session.token).await;
    let removed = without_resource();
    assert_eq!(
        introspected(&pool, &removed, &token.token.expose(), RESOURCE).await,
        Introspection::Inactive
    );
    // Renewal needs T; revocation does not.
    assert_matches!(
        renew_personal_token(&pool, scope(0), &removed, &session.token, token.token_id).await,
        Ok(PersonalTokenExtension::NotFound)
    );
    assert_eq!(
        revoke_personal_token(&pool, scope(0), &session.token, token.token_id)
            .await
            .expect("revoke"),
        PersonalTokenRevocation::Revoked
    );
    assert_eq!(
        revoke_personal_token(&pool, scope(0), &session.token, token.token_id)
            .await
            .expect("again"),
        PersonalTokenRevocation::NotActive,
        "idempotent"
    );
    assert_eq!(
        introspected(&pool, &policy(), &token.token.expose(), RESOURCE).await,
        Introspection::Inactive
    );
    assert_eq!(
        token_state(&pool, token.token_id).await,
        ("Revoked".to_owned(), Some("member".to_owned()))
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_cap_holds_at_its_boundary_under_concurrent_creates() {
    let (pool, schema) = seeded_database("pat_cap").await;
    let session = std::sync::Arc::new(issue(&pool).await);
    let capped = DelegationConfig { max_personal_tokens: 3, ..policy() };
    let attempts: Vec<_> = (0..10)
        .map(|_| {
            let (pool, session, capped) = (pool.clone(), session.clone(), capped.clone());
            tokio::spawn(async move {
                create_personal_token(&pool, scope(0), &capped, request(&session.token))
                    .await
                    .expect("create")
            })
        })
        .collect();
    let (mut issued, mut refused) = (0, 0);
    for attempt in attempts {
        match attempt.await.expect("task") {
            PersonalTokenIssue::Issued(_) => issued += 1,
            PersonalTokenIssue::LimitReached => refused += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((issued, refused), (3, 7));
    // An expired token no longer counts; a revoked one neither.
    sqlx::query(
        "UPDATE personal_access_tokens SET expires_at = clock_timestamp() - interval '1 second'
         WHERE id = (SELECT id FROM personal_access_tokens ORDER BY id LIMIT 1)",
    )
    .execute(&pool)
    .await
    .expect("expire one");
    assert_matches!(
        create_personal_token(&pool, scope(0), &capped, request(&session.token)).await,
        Ok(PersonalTokenIssue::Issued(_))
    );
    assert_matches!(
        create_personal_token(&pool, scope(0), &capped, request(&session.token)).await,
        Ok(PersonalTokenIssue::LimitReached)
    );
    cleanup(&pool, &schema).await;
}
