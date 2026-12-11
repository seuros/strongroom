//! Suspension, reinstatement and session revocation against a real schema:
//! what each ends in every app of the org, what survives, refusals that write
//! nothing, and the refusal (never a wait, never a survivor) while a session
//! is mid-rotation.

use super::*;
use strongroom_core::auth::account_control::{
    AccountControlError, Reinstatement, Suspension, reinstate_account, revoke_user_sessions,
    suspend_account,
};
use strongroom_core::auth::recovery::{Recover, RecoveryIssue, complete_recovery, issue_recovery};
use strongroom_core::auth::session::{SessionScope, load_session_in_scope};
use strongroom_core::config::{PasswordPolicy, RecoveryTtl};

use super::registration::scope;

/// Another app of the seeded org, which the seeded user is granted too.
const OTHER_APP: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00a3);

async fn grant_other_app(pool: &PgPool) {
    sqlx::query(
        "WITH app AS (INSERT INTO apps (id, org_id, name) VALUES ($1, $2, 'Other') RETURNING id)
         INSERT INTO app_grants (user_id, app_id, state) SELECT $3, id, 'Granted' FROM app",
    )
    .bind(OTHER_APP)
    .bind(ORG)
    .bind(USER)
    .execute(pool)
    .await
    .expect("other app");
}

async fn login_to(pool: &PgPool, app_id: Uuid) -> Result<LoginResult, Error> {
    let request = LoginRequest {
        org_id: ORG,
        app_id,
        identity_kind: "email",
        identity: "user@example.com",
        password: "password123",
    };
    login_with_password(pool, request, SessionTtl::from_secs(3600).expect("ttl")).await
}

async fn recovery_link(pool: &PgPool) -> RecoveryIssue {
    issue_recovery(pool, scope(0), "email", "user@example.com", RecoveryTtl::default())
        .await
        .expect("issue")
}

async fn account_state(pool: &PgPool) -> String {
    sqlx::query_scalar("SELECT state FROM accounts WHERE user_id = $1 AND org_id = $2")
        .bind(USER)
        .bind(ORG)
        .fetch_one(pool)
        .await
        .expect("account")
}

/// `(event_type, meta)` of every event after the seed's, oldest first.
async fn events_of(pool: &PgPool, types: &[&str]) -> Vec<(String, Option<String>)> {
    sqlx::query_as(
        "SELECT event_type, meta::text FROM events WHERE event_type = ANY($1) ORDER BY at, id",
    )
    .bind(types)
    .fetch_all(pool)
    .await
    .expect("events")
}

async fn event_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events").fetch_one(pool).await.expect("events")
}

/// The 55P03 a NOWAIT lock raises, from whichever error wraps it.
pub fn lock_not_available(error: &Error) -> bool {
    matches!(error, Error::Db(db) if db.as_database_error()
        .and_then(sqlx::error::DatabaseError::code)
        .is_some_and(|code| code == "55P03"))
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn suspension_ends_every_session_and_link_in_the_org_until_reinstated() {
    let (pool, schema) = seeded_database("suspend").await;
    grant_other_app(&pool).await;
    let here = issue(&pool).await;
    let there = login_to(&pool, OTHER_APP).await.expect("login to the other app");
    let RecoveryIssue::Issued(link) = recovery_link(&pool).await else {
        panic!("expected a recovery link");
    };

    assert_eq!(
        suspend_account(&pool, scope(0), USER).await.expect("suspend"),
        Suspension::Suspended { revoked_sessions: 2 }
    );
    assert_eq!(account_state(&pool).await, "Suspended");
    let other = SessionScope { app_id: OTHER_APP, ..scope(0) };
    for (token, scope) in [(&here.token, scope(0)), (&there.token, other)] {
        assert_matches!(
            load_session_in_scope(&pool, token, scope).await,
            Err(Error::Auth(AuthError::SessionNotFound))
        );
    }
    assert_matches!(login_to(&pool, APP).await, Err(Error::Auth(AuthError::AccountInactive)));
    assert_matches!(recovery_link(&pool).await, RecoveryIssue::NotFound);
    let policy = PasswordPolicy::default();
    let recover = async || {
        complete_recovery(&pool, scope(0), &link.token, "staple battery horse", &policy).await
    };
    assert_eq!(recover().await.expect("recover"), Recover::Invalid);
    assert_eq!(
        suspend_account(&pool, scope(0), USER).await.expect("repeat"),
        Suspension::AlreadySuspended
    );
    assert_eq!(
        events_of(&pool, &["AccountSuspend", "Revoke"]).await,
        [
            ("AccountSuspend".to_owned(), None),
            ("Revoke".to_owned(), Some(r#"{"reason": "suspension"}"#.to_owned())),
            ("Revoke".to_owned(), Some(r#"{"reason": "suspension"}"#.to_owned())),
        ],
        "one AccountSuspend, then a Revoke per session; the repeat wrote nothing"
    );

    assert_eq!(
        reinstate_account(&pool, scope(0), USER).await.expect("reinstate"),
        Reinstatement::Reinstated
    );
    assert_eq!(
        reinstate_account(&pool, scope(0), USER).await.expect("repeat"),
        Reinstatement::AlreadyActive
    );
    // Nothing the suspension ended comes back: the user logs in afresh.
    assert_matches!(
        load_session_in_scope(&pool, &here.token, scope(0)).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    assert_eq!(recover().await.expect("recover"), Recover::Invalid);
    let fresh = login_to(&pool, APP).await.expect("login after reinstatement");
    load_session_in_scope(&pool, &fresh.token, scope(0)).await.expect("a fresh session");
    assert_eq!(events_of(&pool, &["AccountReinstate"]).await.len(), 1);

    for function in [
        "suspend_account(uuid,uuid,uuid)",
        "reinstate_account(uuid,uuid,uuid)",
        "revoke_user_sessions(uuid,uuid,uuid)",
    ] {
        assert!(!publicly_executable(&pool, function).await, "{function}");
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn account_control_refuses_strangers_and_disabled_accounts_without_writing() {
    let (pool, schema) = seeded_database("controlrefused").await;
    let session = issue(&pool).await;
    let before = event_count(&pool).await;
    let stranger = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0bad);
    // The org's account alone is not membership: the namespace's app grants it.
    let ungranted = SessionScope { app_id: Uuid::max(), ..scope(0) };
    for (user, scope) in [(stranger, scope(0)), (USER, ungranted)] {
        assert_matches!(
            suspend_account(&pool, scope, user).await,
            Err(AccountControlError::NotFound)
        );
        assert_matches!(
            reinstate_account(&pool, scope, user).await,
            Err(AccountControlError::NotFound)
        );
        assert_matches!(
            revoke_user_sessions(&pool, scope, user).await,
            Err(AccountControlError::NotFound)
        );
    }
    sqlx::query("UPDATE accounts SET state = 'Disabled' WHERE user_id = $1")
        .bind(USER)
        .execute(&pool)
        .await
        .expect("disable");
    assert_matches!(
        suspend_account(&pool, scope(0), USER).await,
        Err(AccountControlError::AccountDisabled)
    );
    assert_matches!(
        reinstate_account(&pool, scope(0), USER).await,
        Err(AccountControlError::AccountDisabled)
    );
    assert_eq!(event_count(&pool).await, before, "refusals write nothing");
    assert_eq!(account_state(&pool).await, "Disabled");
    // Revocation applies whatever the account's state.
    assert_eq!(revoke_user_sessions(&pool, scope(0), USER).await.expect("revoke"), 1);
    let state: String = sqlx::query_scalar("SELECT state FROM sessions WHERE id = $1")
        .bind(session.session_id)
        .fetch_one(&pool)
        .await
        .expect("session");
    assert_eq!(state, "Revoked");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn revocation_ends_every_session_but_keeps_the_account_and_its_links() {
    let (pool, schema) = seeded_database("revokeall").await;
    grant_other_app(&pool).await;
    let here = issue(&pool).await;
    let there = login_to(&pool, OTHER_APP).await.expect("login to the other app");
    let RecoveryIssue::Issued(link) = recovery_link(&pool).await else {
        panic!("expected a recovery link");
    };
    assert_eq!(revoke_user_sessions(&pool, scope(0), USER).await.expect("revoke"), 2);
    for token in [&here.token, &there.token] {
        assert_matches!(
            load_session(&pool, token).await,
            Err(Error::Auth(AuthError::SessionNotFound))
        );
    }
    assert_eq!(account_state(&pool).await, "Active");
    login_to(&pool, APP).await.expect("the account still logs in");
    let link_state: String = sqlx::query_scalar("SELECT state FROM tokens WHERE id = $1")
        .bind(link.token_id)
        .fetch_one(&pool)
        .await
        .expect("link");
    assert_eq!(link_state, "Issued", "a link reaches only the mailbox's owner");
    let reasons = events_of(&pool, &["Revoke"]).await;
    assert_eq!(
        reasons,
        vec![("Revoke".to_owned(), Some(r#"{"reason": "service"}"#.to_owned())); 2]
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_session_mid_rotation_refuses_suspension_and_revocation_rather_than_surviving_them() {
    let (pool, schema) = seeded_database("controlrotate").await;
    let session = issue(&pool).await;
    // A rotation that has locked its session row and will want the user row.
    let mut rotation = pool.begin().await.expect("rotation");
    sqlx::query("SELECT 1 FROM sessions WHERE token_digest = $1 FOR UPDATE")
        .bind(&session.token.digest().as_bytes()[..])
        .execute(&mut *rotation)
        .await
        .expect("the rotation's session lock");
    let suspended = suspend_account(&pool, scope(0), USER).await;
    assert_matches!(&suspended, Err(AccountControlError::Core(error)) if lock_not_available(error));
    let revoked = revoke_user_sessions(&pool, scope(0), USER).await;
    assert_matches!(&revoked, Err(AccountControlError::Core(error)) if lock_not_available(error));
    rotation.rollback().await.expect("rotation done");
    assert_eq!(account_state(&pool).await, "Active", "the refused suspension rolled back");
    load_session(&pool, &session.token).await.expect("nothing was revoked");
    assert_eq!(
        suspend_account(&pool, scope(0), USER).await.expect("retry"),
        Suspension::Suspended { revoked_sessions: 1 }
    );
    cleanup(&pool, &schema).await;
}
