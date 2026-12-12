use super::*;
use strongroom_core::auth::registration::{
    RegistrationError, RegistrationReceipt, RegistrationRequest, cancel_registration, register,
    register_username,
};
use strongroom_core::auth::session::{
    SessionScope, load_session_in_scope, rotate_session_in_scope,
};
use strongroom_core::auth::verification::{
    Issue, VerificationToken, Verify, consume_verification, issue_verification,
};
use strongroom_core::config::{PasswordPolicy, PasswordRefusal, UnverifiedGrace, VerificationTtl};
use strongroom_core::machines::identity::IdentityState;

pub const NEW_USER_PASSWORD: &str = "correct horse battery";

pub const NEW_USER: RegistrationRequest<'static> = RegistrationRequest {
    external_id: "app-user-7",
    identity_kind: "email",
    identity: "New.User@Example.test",
    password: Some(NEW_USER_PASSWORD),
};

/// The seeded namespace, admitting unverified identities for `hours`.
pub fn scope(hours: u16) -> SessionScope {
    SessionScope {
        org_id: ORG,
        app_id: APP,
        unverified_grace: UnverifiedGrace::try_from(hours).expect("grace"),
    }
}

pub async fn registered(pool: &PgPool, request: RegistrationRequest<'_>) -> RegistrationReceipt {
    register(pool, scope(0), request, &PasswordPolicy::default()).await.expect("registration")
}

pub fn ttl() -> VerificationTtl {
    VerificationTtl::default()
}

pub async fn issued(pool: &PgPool, user: Uuid) -> VerificationToken {
    match issue_verification(pool, scope(0), user, ttl()).await.expect("issue") {
        Issue::Issued(issued) => issued.token,
        other => panic!("expected a link, got {other:?}"),
    }
}

/// Principals, identities, credentials, receipts, events and links.
async fn counts(pool: &PgPool) -> [i64; 6] {
    let row: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM identities),
                (SELECT count(*) FROM credentials), (SELECT count(*) FROM registration_bindings),
                (SELECT count(*) FROM events), (SELECT count(*) FROM tokens)",
    )
    .fetch_one(pool)
    .await
    .expect("counts");
    row.into()
}

pub const NEW_USER_LOGIN: LoginRequest<'static> = LoginRequest {
    org_id: ORG,
    app_id: APP,
    identity_kind: "email",
    identity: "new.user@example.test",
    password: NEW_USER_PASSWORD,
};

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn registration_creates_one_unverified_principal_and_replays_without_rehashing() {
    let (pool, schema) = seeded_database("register").await;
    let before = counts(&pool).await;
    let receipt = registered(&pool, NEW_USER).await;
    assert!(receipt.created);
    assert_eq!(receipt.identity_state, IdentityState::Unverified);
    let after = counts(&pool).await;
    assert_eq!(
        after,
        [before[0] + 1, before[1] + 1, before[2] + 1, before[3] + 1, before[4] + 1, before[5]]
    );
    let stored: (String, String, String, String, String, String) = sqlx::query_as(
        "SELECT a.state, g.state, i.value, i.state, c.state, c.secret_hash
         FROM identities i JOIN accounts a ON a.user_id = i.user_id AND a.org_id = i.org_id
         JOIN app_grants g ON g.user_id = i.user_id AND g.app_id = $2
         JOIN credentials c ON c.identity_id = i.id WHERE i.id = $1",
    )
    .bind(receipt.identity_id)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("registered principal");
    let hash = stored.5.clone();
    assert_eq!(
        (stored.0.as_str(), stored.1.as_str(), stored.2.as_str(), stored.3.as_str()),
        ("Active", "Granted", "new.user@example.test", "Unverified")
    );
    assert!(hash.starts_with("$argon2id$v=19$") && !hash.contains("correct horse"));
    let event: (Option<Uuid>, Option<Uuid>, bool, String) = sqlx::query_as(
        "SELECT user_id, identity_id, xact_id IS NOT NULL, meta::text FROM events
         WHERE event_type = 'Register'",
    )
    .fetch_one(&pool)
    .await
    .expect("Register event");
    assert_eq!(
        (event.0, event.1, event.2),
        (Some(receipt.user_id), Some(receipt.identity_id), true)
    );
    assert!(!event.3.contains("argon2") && !event.3.contains("correct"), "{}", event.3);

    // A replay with another spelling of the same address and another password
    // gets the receipt and changes nothing: no second hash, no replacement.
    let replay = RegistrationRequest {
        identity: " NEW.USER@example.TEST",
        password: Some("a different password"),
        ..NEW_USER
    };
    assert_eq!(registered(&pool, replay).await, RegistrationReceipt { created: false, ..receipt });
    let unchanged: String =
        sqlx::query_scalar("SELECT secret_hash FROM credentials WHERE identity_id = $1")
            .bind(receipt.identity_id)
            .fetch_one(&pool)
            .await
            .expect("hash");
    assert_eq!(unchanged, hash);
    assert_eq!(counts(&pool).await, after);

    let policy = PasswordPolicy::default();
    for (request, expected) in [
        (RegistrationRequest { identity: "other@example.test", ..NEW_USER }, "binding"),
        (RegistrationRequest { external_id: "app-user-8", ..NEW_USER }, "taken"),
        // The seeded principal's, which registration never created.
        (
            RegistrationRequest {
                external_id: "app-user-9",
                identity: "USER@example.com",
                ..NEW_USER
            },
            "taken",
        ),
        (
            RegistrationRequest { external_id: "app-user-10", password: Some("short"), ..NEW_USER },
            "short",
        ),
        (
            RegistrationRequest {
                external_id: "app-user-11",
                identity_kind: "username",
                ..NEW_USER
            },
            "invalid",
        ),
    ] {
        let result = register(&pool, scope(0), request, &policy).await;
        match expected {
            "binding" => assert_matches!(result, Err(RegistrationError::BindingConflict)),
            "taken" => assert_matches!(result, Err(RegistrationError::IdentityTaken)),
            "short" => assert_matches!(
                result,
                Err(RegistrationError::InvalidPassword(PasswordRefusal::TooShort))
            ),
            _ => assert_matches!(result, Err(RegistrationError::InvalidRequest)),
        }
        assert_eq!(counts(&pool).await, after, "{request:?}");
    }
    let foreign = SessionScope { app_id: Uuid::max(), ..scope(0) };
    let elsewhere =
        RegistrationRequest { external_id: "app-user-12", identity: "x@example.test", ..NEW_USER };
    assert_matches!(
        register(&pool, foreign, elsewhere, &policy).await,
        Err(RegistrationError::InvalidScope)
    );
    assert_eq!(counts(&pool).await, after);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn concurrent_registrations_of_one_identity_leave_exactly_one_principal() {
    let (pool, schema) = seeded_database("registerrace").await;
    let before = counts(&pool).await;
    let policy = PasswordPolicy::default();
    let attempts = ["race-1", "race-2", "race-3", "race-4"].map(|external_id| {
        register(&pool, scope(0), RegistrationRequest { external_id, ..NEW_USER }, &policy)
    });
    let [a, b, c, d] = attempts;
    let results = tokio::join!(a, b, c, d);
    let results = [results.0, results.1, results.2, results.3];
    let created = results.iter().filter(|result| matches!(result, Ok(receipt) if receipt.created));
    assert_eq!(created.count(), 1, "{results:?}");
    let taken =
        results.iter().filter(|result| matches!(result, Err(RegistrationError::IdentityTaken)));
    assert_eq!(taken.count(), 3, "{results:?}");
    let once = counts(&pool).await;
    assert_eq!(once[..4], [before[0] + 1, before[1] + 1, before[2] + 1, before[3] + 1]);
    // The same external ID raced against itself: one creates, the other replays.
    let retry =
        RegistrationRequest { external_id: "race-5", identity: "second@example.test", ..NEW_USER };
    let (left, right) = tokio::join!(
        register(&pool, scope(0), retry, &policy),
        register(&pool, scope(0), retry, &policy),
    );
    let (left, right) = (left.expect("first"), right.expect("retry"));
    assert_ne!(left.created, right.created);
    assert_eq!((left.user_id, left.identity_id), (right.user_id, right.identity_id));
    assert_eq!(counts(&pool).await[..4], [once[0] + 1, once[1] + 1, once[2] + 1, once[3] + 1]);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn verification_links_are_single_use_revocable_and_store_only_digests() {
    let (pool, schema) = seeded_database("verify").await;
    let receipt = registered(&pool, NEW_USER).await;
    let first = issued(&pool, receipt.user_id).await;
    let second = issued(&pool, receipt.user_id).await;
    let states: Vec<String> = sqlx::query_scalar("SELECT state FROM tokens ORDER BY created_at")
        .fetch_all(&pool)
        .await
        .expect("token states");
    assert_eq!(states, ["Revoked", "Issued"], "a new link revokes the earlier one");
    for token in [&first, &second] {
        let wire = token.expose();
        let leaked: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM tokens t WHERE position($1 IN t::text) > 0)
                  + (SELECT count(*) FROM events e WHERE position($1 IN e::text) > 0)",
        )
        .bind(&wire[5..])
        .fetch_one(&pool)
        .await
        .expect("leak scan");
        assert_eq!(leaked, 0, "only digests are stored");
    }
    let foreign = SessionScope { org_id: Uuid::max(), ..scope(0) };
    assert_eq!(
        consume_verification(&pool, foreign, &second).await.expect("foreign"),
        Verify::Invalid
    );
    assert_eq!(
        consume_verification(&pool, scope(0), &first).await.expect("revoked"),
        Verify::Invalid
    );
    let unknown = VerificationToken::generate().expect("unknown");
    assert_eq!(
        consume_verification(&pool, scope(0), &unknown).await.expect("unknown"),
        Verify::Invalid
    );
    let identity_state = async || -> String {
        sqlx::query_scalar("SELECT state FROM identities WHERE id = $1")
            .bind(receipt.identity_id)
            .fetch_one(&pool)
            .await
            .expect("identity state")
    };
    assert_eq!(identity_state().await, "Unverified", "refusals change nothing");

    assert_eq!(
        consume_verification(&pool, scope(0), &second).await.expect("follow"),
        Verify::Verified
    );
    assert_eq!(identity_state().await, "Verified");
    // A scanner, then the person: the second visit still reports success.
    assert_eq!(
        consume_verification(&pool, scope(0), &second).await.expect("again"),
        Verify::AlreadyVerified
    );
    let verified: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM events WHERE event_type = 'IdentityVerify' AND identity_id = $1),
                (SELECT count(*) FROM tokens WHERE state = 'Consumed' AND consumed_at IS NOT NULL)",
    )
    .bind(receipt.identity_id)
    .fetch_one(&pool)
    .await
    .expect("verification audit");
    assert_eq!(verified, (1, 1));
    assert_matches!(
        issue_verification(&pool, scope(0), receipt.user_id, ttl()).await.expect("verified"),
        Issue::AlreadyVerified
    );
    assert_matches!(
        issue_verification(&pool, scope(0), Uuid::max(), ttl()).await.expect("unknown user"),
        Issue::NotFound
    );
    let elsewhere = SessionScope { app_id: Uuid::max(), ..scope(0) };
    assert_matches!(
        issue_verification(&pool, elsewhere, receipt.user_id, ttl()).await.expect("foreign app"),
        Issue::NotFound
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn expired_and_disabled_links_change_nothing() {
    let (pool, schema) = seeded_database("verifyexpiry").await;
    let receipt = registered(&pool, NEW_USER).await;
    let token = issued(&pool, receipt.user_id).await;
    sqlx::query("UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .expect("expire the link");
    assert_eq!(
        consume_verification(&pool, scope(0), &token).await.expect("expired"),
        Verify::Expired
    );
    let fresh = issued(&pool, receipt.user_id).await;
    sqlx::query("UPDATE identities SET state = 'Disabled' WHERE id = $1")
        .bind(receipt.identity_id)
        .execute(&pool)
        .await
        .expect("disable");
    assert_eq!(
        consume_verification(&pool, scope(0), &fresh).await.expect("disabled"),
        Verify::Invalid
    );
    let rows: Vec<(String, Option<jiff_sqlx::Timestamp>)> =
        sqlx::query_as("SELECT state, consumed_at FROM tokens ORDER BY created_at")
            .fetch_all(&pool)
            .await
            .expect("tokens");
    let states: Vec<&str> = rows.iter().map(|(state, _)| state.as_str()).collect();
    assert_eq!(states, ["Revoked", "Issued"], "the expired link was revoked by the reissue only");
    assert!(rows.iter().all(|(_, consumed)| consumed.is_none()));
    assert_matches!(
        issue_verification(&pool, scope(0), receipt.user_id, ttl()).await.expect("disabled"),
        Issue::NotFound
    );
    // Retention counts from expiry, whatever the link's state.
    sqlx::query("UPDATE tokens SET expires_at = clock_timestamp() - interval '31 days'")
        .execute(&pool)
        .await
        .expect("age the links");
    let swept = strongroom_core::db::prune::prune(
        &pool,
        strongroom_core::config::RetentionConfig::default(),
        &strongroom_core::db::prune::DelegationRetention::default(),
        100,
    )
    .await
    .expect("prune");
    assert_eq!(swept.tokens, 2);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn unverified_identities_authenticate_only_inside_their_grace() {
    let (pool, schema) = seeded_database("grace").await;
    let receipt = registered(&pool, NEW_USER).await;
    let request = NEW_USER_LOGIN;
    let ttl = SessionTtl::from_secs(3600).expect("ttl");
    let policy = |hours| strongroom_core::auth::login::LoginPolicy {
        ttl,
        unverified_grace: scope(hours).unverified_grace,
    };
    // No grace: refused like any other inactive identity, and nothing issued.
    assert_matches!(
        login_with_password(&pool, request, ttl).await,
        Err(Error::Auth(AuthError::IdentityUnverified))
    );
    let session = login_with_password(&pool, request, policy(1)).await.expect("inside grace");
    assert_eq!(session.user_id, receipt.user_id);
    assert!(!session.identity_verified);
    let loaded = load_session_in_scope(&pool, &session.token, scope(1)).await.expect("graced read");
    assert!(!loaded.identity_verified);
    for strict in [
        load_session(&pool, &session.token).await,
        load_session_in_scope(&pool, &session.token, scope(0)).await,
    ] {
        assert_matches!(strict, Err(Error::Auth(AuthError::SessionNotFound)));
    }
    assert_matches!(
        rotate_session_in_scope(&pool, &session.token, sessions(), scope(0)).await.expect("strict"),
        Rotation::Denied
    );
    let successor = rotated(
        rotate_session_in_scope(&pool, &session.token, sessions(), scope(1)).await.expect("graced"),
    );
    assert!(!successor.session.identity_verified);

    // The grace counts from the identity's creation, not from the login.
    sqlx::query("UPDATE identities SET created_at = clock_timestamp() - interval '61 minutes' WHERE id = $1")
        .bind(receipt.identity_id)
        .execute(&pool)
        .await
        .expect("age the identity");
    assert_matches!(
        login_with_password(&pool, request, policy(1)).await,
        Err(Error::Auth(AuthError::IdentityUnverified))
    );
    assert_matches!(
        load_session_in_scope(&pool, &successor.token, scope(1)).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    assert_matches!(
        rotate_session_in_scope(&pool, &successor.token, sessions(), scope(1)).await.expect("late"),
        Rotation::Denied
    );
    load_session_in_scope(&pool, &successor.token, scope(2))
        .await
        .expect("a longer grace admits it");

    // Verified: every policy admits it, and every answer says so.
    let token = issued(&pool, receipt.user_id).await;
    assert_eq!(
        consume_verification(&pool, scope(0), &token).await.expect("verify"),
        Verify::Verified
    );
    let verified = login_with_password(&pool, request, ttl).await.expect("verified login");
    assert!(verified.identity_verified);
    assert!(load_session(&pool, &verified.token).await.expect("strict read").identity_verified);
    let earlier = load_session_in_scope(&pool, &successor.token, scope(0)).await;
    assert!(earlier.expect("a session issued before verification").identity_verified);
    let strict =
        rotated(rotate_session(&pool, &verified.token, sessions()).await.expect("rotation"));
    assert!(strict.session.identity_verified);
    cleanup(&pool, &schema).await;
}

/// Whether `user` still exists, and how many events name it.
async fn principal(pool: &PgPool, user: Uuid) -> (bool, i64, i64) {
    sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1),
                (SELECT count(*) FROM events WHERE user_id = $1),
                (SELECT count(*) FROM tokens WHERE user_id = $1)",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("principal")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn cancelling_an_unverified_registration_frees_its_address_and_keeps_its_events() {
    let (pool, schema) = seeded_database("cancel").await;
    let before = counts(&pool).await;
    let receipt = registered(&pool, NEW_USER).await;
    let session = login_with_password(
        &pool,
        NEW_USER_LOGIN,
        strongroom_core::auth::login::LoginPolicy {
            ttl: SessionTtl::from_secs(3600).expect("ttl"),
            unverified_grace: scope(1).unverified_grace,
        },
    )
    .await
    .expect("a graced login");
    issued(&pool, receipt.user_id).await;
    let cancelled =
        cancel_registration(&pool, scope(0), NEW_USER.external_id).await.expect("cancel");
    assert_eq!((cancelled.user_id, cancelled.identity_id), (receipt.user_id, receipt.identity_id));
    // Every row it made is gone (sessions and links too); the events stay.
    let after = counts(&pool).await;
    assert_eq!(after[..4], before[..4]);
    assert_eq!(after[5], before[5]);
    assert_eq!(principal(&pool, receipt.user_id).await, (false, 3, 0));
    let last: (String, String, Option<Uuid>) = sqlx::query_as(
        "SELECT event_type, actor_type, identity_id FROM events ORDER BY at DESC, id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("cancel event");
    assert_eq!(
        last,
        ("RegistrationCancel".to_owned(), "service".to_owned(), Some(receipt.identity_id))
    );
    assert_matches!(
        load_session_in_scope(&pool, &session.token, scope(1)).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    assert_matches!(
        cancel_registration(&pool, scope(0), NEW_USER.external_id).await,
        Err(RegistrationError::NotFound)
    );
    // The address and the external ID are free for the person who owns them.
    let reclaimed = registered(&pool, NEW_USER).await;
    assert!(reclaimed.created);
    assert_ne!(reclaimed.user_id, receipt.user_id);

    let token = issued(&pool, reclaimed.user_id).await;
    consume_verification(&pool, scope(0), &token).await.expect("verify");
    assert_matches!(
        cancel_registration(&pool, scope(0), NEW_USER.external_id).await,
        Err(RegistrationError::AlreadyVerified)
    );
    let other =
        RegistrationRequest { external_id: "app-user-8", identity: "x@example.test", ..NEW_USER };
    let disabled = registered(&pool, other).await;
    sqlx::query("UPDATE identities SET state = 'Disabled' WHERE id = $1")
        .bind(disabled.identity_id)
        .execute(&pool)
        .await
        .expect("disable");
    assert_matches!(
        cancel_registration(&pool, scope(0), "app-user-8").await,
        Err(RegistrationError::IdentityDisabled)
    );
    let foreign = SessionScope { app_id: Uuid::max(), ..scope(0) };
    assert_matches!(
        cancel_registration(&pool, foreign, "app-user-8").await,
        Err(RegistrationError::NotFound)
    );
    for external_id in ["", " app-user-8", "a\u{0}b"] {
        assert_matches!(
            cancel_registration(&pool, scope(0), external_id).await,
            Err(RegistrationError::InvalidRequest),
            "{external_id:?}"
        );
    }
    assert!(principal(&pool, disabled.user_id).await.0, "refusals delete nothing");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn cancelling_refuses_rather_than_deadlocking_with_a_rotation_in_flight() {
    let (pool, schema) = seeded_database("cancelrotate").await;
    let receipt = registered(&pool, NEW_USER).await;
    let graced = strongroom_core::auth::login::LoginPolicy {
        ttl: SessionTtl::from_secs(3600).expect("ttl"),
        unverified_grace: scope(1).unverified_grace,
    };
    let session = login_with_password(&pool, NEW_USER_LOGIN, graced).await.expect("login");
    // A rotation that has locked its session row and not yet inserted the
    // successor, which will want a key-share lock on the user row.
    let mut rotation = pool.begin().await.expect("rotation");
    sqlx::query("SELECT 1 FROM sessions WHERE token_digest = $1 FOR UPDATE")
        .bind(&session.token.digest().as_bytes()[..])
        .execute(&mut *rotation)
        .await
        .expect("the rotation's session lock");
    let refused = cancel_registration(&pool, scope(0), NEW_USER.external_id).await;
    let code = match &refused {
        Err(RegistrationError::Core(Error::Db(error))) => error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned),
        other => panic!("expected a retryable refusal, got {other:?}"),
    };
    assert_eq!(code.as_deref(), Some("55P03"), "lock_not_available, never a wait");
    rotation.rollback().await.expect("rotation done");
    assert!(principal(&pool, receipt.user_id).await.0, "the refused cancel rolled back");
    cancel_registration(&pool, scope(0), NEW_USER.external_id).await.expect("retry succeeds");
    cleanup(&pool, &schema).await;
}

/// A login between `login_context`'s two statements: it holds the user row and
/// has yet to take its shared lock on the identity. `operation` must queue on
/// the user and hold nothing the login needs next; with the identity locked
/// first, this is a deadlock.
pub async fn while_a_login_holds_the_user<T>(
    pool: &PgPool,
    operation: impl std::future::Future<Output = T>,
) -> T {
    let mut login = pool.begin().await.expect("login");
    let blocker: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *login).await.expect("PID");
    sqlx::query(
        "SELECT u.id FROM identities i JOIN users u ON u.id = i.user_id
         WHERE i.org_id = $1 AND i.kind = 'email' AND i.value = $2 FOR UPDATE OF u",
    )
    .bind(ORG)
    .bind(NEW_USER_LOGIN.identity)
    .execute(&mut *login)
    .await
    .expect("login's user lock");
    let (result, ()) = tokio::join!(operation, async {
        super::passwords::wait_for_login(pool, blocker).await;
        let locked: i64 =
            sqlx::query_scalar("SELECT count(*) FROM login_context($1, $2, 'email', $3)")
                .bind(ORG)
                .bind(APP)
                .bind(NEW_USER_LOGIN.identity)
                .fetch_one(&mut *login)
                .await
                .expect("the identity is free while the operation waits on the user");
        assert_eq!(locked, 1);
        login.commit().await.expect("commit login");
    });
    result
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn issuing_and_confirming_links_serialize_with_login_on_the_user_in_either_order() {
    let (pool, schema) = seeded_database("verifylockorder").await;
    let receipt = registered(&pool, NEW_USER).await;
    let graced = strongroom_core::auth::login::LoginPolicy {
        ttl: SessionTtl::from_secs(3600).expect("ttl"),
        unverified_grace: scope(1).unverified_grace,
    };

    // Login first, issue second.
    let issue = issue_verification(&pool, scope(0), receipt.user_id, ttl());
    let first = while_a_login_holds_the_user(&pool, issue).await.expect("issue after the login");
    let Issue::Issued(first) = first else { panic!("expected a link, got {first:?}") };

    // Issue first, login second: a login that verified its password waits on
    // the user row the issue holds, then completes.
    let mut issuing = pool.begin().await.expect("issue");
    let blocker: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *issuing).await.expect("PID");
    let digest = SessionToken::generate().expect("stand-in digest").digest();
    sqlx::query("SELECT * FROM issue_verification_token($1, $2, $3, $4, 3600)")
        .bind(ORG)
        .bind(APP)
        .bind(receipt.user_id)
        .bind(&digest.as_bytes()[..])
        .execute(&mut *issuing)
        .await
        .expect("held issue");
    let (login, ()) = tokio::join!(login_with_password(&pool, NEW_USER_LOGIN, graced), async {
        super::passwords::wait_for_login(&pool, blocker).await;
        issuing.commit().await.expect("commit issue");
    });
    login.expect("the login completes after the issue");

    // Confirming takes the same order as issuing.
    let confirm = consume_verification(&pool, scope(0), &first.token);
    let revoked = while_a_login_holds_the_user(&pool, confirm).await.expect("confirm");
    assert_eq!(revoked, Verify::Invalid, "the later issue revoked this link");
    let token = issued(&pool, receipt.user_id).await;
    let confirm = consume_verification(&pool, scope(0), &token);
    let verified = while_a_login_holds_the_user(&pool, confirm).await.expect("confirm");
    assert_eq!(verified, Verify::Verified);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_replay_is_answered_from_its_receipt_before_the_password_policy() {
    let (pool, schema) = seeded_database("registerpolicy").await;
    let receipt = registered(&pool, NEW_USER).await;
    // A replay made under a looser policy still gets its receipt, not a refusal.
    let stricter = PasswordPolicy { min_length: 64, max_bytes: 1024 };
    let replayed = register(&pool, scope(0), NEW_USER, &stricter).await.expect("replay");
    assert_eq!(replayed, RegistrationReceipt { created: false, ..receipt });
    let fresh =
        RegistrationRequest { external_id: "app-user-8", identity: "x@example.test", ..NEW_USER };
    assert_matches!(
        register(&pool, scope(0), fresh, &stricter).await,
        Err(RegistrationError::InvalidPassword(PasswordRefusal::TooShort))
    );
    cleanup(&pool, &schema).await;
}

/// `NEW_USER` without a password.
pub const BARE_USER: RegistrationRequest<'static> =
    RegistrationRequest { password: None, ..NEW_USER };

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_registration_without_a_password_creates_no_credential_replays_and_cancels() {
    let (pool, schema) = seeded_database("registerbare").await;
    let before = counts(&pool).await;
    let receipt = registered(&pool, BARE_USER).await;
    assert!(receipt.created);
    assert_eq!(receipt.identity_state, IdentityState::Unverified);
    let after = counts(&pool).await;
    assert_eq!(
        after,
        [before[0] + 1, before[1] + 1, before[2], before[3] + 1, before[4] + 1, before[5]],
        "a principal, its identity, a receipt and an event; no credential"
    );
    let stored: (String, String, String, Option<Uuid>, i64) = sqlx::query_as(
        "SELECT a.state, g.state, i.state, b.credential_id,
                (SELECT count(*) FROM credentials c WHERE c.user_id = i.user_id)
         FROM identities i JOIN accounts a ON a.user_id = i.user_id AND a.org_id = i.org_id
         JOIN app_grants g ON g.user_id = i.user_id AND g.app_id = $2
         JOIN registration_bindings b ON b.identity_id = i.id WHERE i.id = $1",
    )
    .bind(receipt.identity_id)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("registered principal");
    assert_eq!(
        stored,
        ("Active".to_owned(), "Granted".to_owned(), "Unverified".to_owned(), None, 0)
    );
    let meta: String =
        sqlx::query_scalar("SELECT meta::text FROM events WHERE event_type = 'Register'")
            .fetch_one(&pool)
            .await
            .expect("Register event");
    assert_eq!(meta, r#"{"credential_id": null}"#);

    // A replay, without a password or with one, answers the receipt and writes
    // nothing: the digest covers the identity only.
    for password in [None, Some("a password now"), Some("")] {
        let replay =
            RegistrationRequest { identity: "NEW.user@example.test", password, ..NEW_USER };
        assert_eq!(
            registered(&pool, replay).await,
            RegistrationReceipt { created: false, ..receipt },
            "{password:?}"
        );
    }
    assert_eq!(counts(&pool).await, after);
    // An empty password is a password, and the policy refuses it.
    let empty = RegistrationRequest {
        external_id: "app-user-8",
        identity: "x@example.test",
        password: Some(""),
        ..NEW_USER
    };
    assert_matches!(
        register(&pool, scope(0), empty, &PasswordPolicy::default()).await,
        Err(RegistrationError::InvalidPassword(PasswordRefusal::TooShort))
    );
    assert_eq!(counts(&pool).await, after);

    // No credential, so no password logs in, verified or graced: the answer
    // and the work are an unknown identity's (a dummy verification).
    let graced = strongroom_core::auth::login::LoginPolicy {
        ttl: SessionTtl::from_secs(3600).expect("ttl"),
        unverified_grace: scope(1).unverified_grace,
    };
    for password in [NEW_USER_PASSWORD, ""] {
        assert_matches!(
            login_with_password(&pool, LoginRequest { password, ..NEW_USER_LOGIN }, graced).await,
            Err(Error::Auth(AuthError::IdentityNotFound))
        );
    }

    let cancelled = cancel_registration(&pool, scope(0), BARE_USER.external_id)
        .await
        .expect("cancel a registration without a password");
    assert_eq!((cancelled.user_id, cancelled.identity_id), (receipt.user_id, receipt.identity_id));
    let gone = counts(&pool).await;
    assert_eq!(gone[..4], before[..4]);
    assert_eq!(principal(&pool, receipt.user_id).await, (false, 2, 0));
    // The address is free again, and may now come with a password.
    let reclaimed = registered(&pool, NEW_USER).await;
    assert!(reclaimed.created);
    login_with_password(&pool, NEW_USER_LOGIN, graced).await.expect("a password registration");
    cleanup(&pool, &schema).await;
}

const NAMED_USER: RegistrationRequest<'static> = RegistrationRequest {
    external_id: "app-user-30",
    identity_kind: "username",
    identity: "mac-mini-2012",
    password: Some(NEW_USER_PASSWORD),
};

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_username_registers_verified_logs_in_without_grace_and_cannot_be_cancelled() {
    let (pool, schema) = seeded_database("username").await;
    let policy = PasswordPolicy::default();
    let before = counts(&pool).await;
    let receipt = register_username(&pool, scope(0), NAMED_USER, &policy).await.expect("username");
    assert!(receipt.created);
    assert_eq!(receipt.identity_state, IdentityState::Verified);
    let after = counts(&pool).await;
    assert_eq!(
        after,
        [before[0] + 1, before[1] + 1, before[2] + 1, before[3] + 1, before[4] + 1, before[5]]
    );
    let stored: (String, String, String, String) = sqlx::query_as(
        "SELECT i.kind, i.value, i.state, c.secret_hash
         FROM identities i JOIN credentials c ON c.identity_id = i.id WHERE i.id = $1",
    )
    .bind(receipt.identity_id)
    .fetch_one(&pool)
    .await
    .expect("registered username");
    assert_eq!(
        (stored.0.as_str(), stored.1.as_str(), stored.2.as_str()),
        ("username", "mac-mini-2012", "Verified")
    );
    assert!(stored.3.starts_with("$argon2id$v=19$") && !stored.3.contains("correct horse"));

    // Strict login, no grace: the identity is verified from the start and stays so.
    let session_ttl = SessionTtl::from_secs(3600).expect("ttl");
    let login = LoginRequest {
        org_id: ORG,
        app_id: APP,
        identity_kind: "username",
        identity: "mac-mini-2012",
        password: NEW_USER_PASSWORD,
    };
    let session = login_with_password(&pool, login, session_ttl).await.expect("login");
    assert_eq!(session.user_id, receipt.user_id);
    assert!(session.identity_verified);
    sqlx::query(
        "UPDATE identities SET created_at = clock_timestamp() - interval '10 years' WHERE id = $1",
    )
    .bind(receipt.identity_id)
    .execute(&pool)
    .await
    .expect("age the identity");
    login_with_password(&pool, login, session_ttl).await.expect("login long after any grace");
    // Names are bytes: another case is another, unregistered, name.
    assert!(
        login_with_password(
            &pool,
            LoginRequest { identity: "Mac-Mini-2012", ..login },
            session_ttl
        )
        .await
        .is_err()
    );

    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_registered_username_replays_conflicts_and_is_never_withdrawn() {
    let (pool, schema) = seeded_database("usernamereplay").await;
    let policy = PasswordPolicy::default();
    let receipt = register_username(&pool, scope(0), NAMED_USER, &policy).await.expect("username");
    // A replay returns the receipt and writes nothing, whatever its password.
    let replay = RegistrationRequest { password: Some("a different password"), ..NAMED_USER };
    assert_eq!(
        register_username(&pool, scope(0), replay, &policy).await.expect("replay"),
        RegistrationReceipt { created: false, ..receipt }
    );
    let settled = counts(&pool).await;
    for (request, expected) in [
        (RegistrationRequest { identity: "other-name", ..NAMED_USER }, "binding"),
        (RegistrationRequest { external_id: "app-user-31", ..NAMED_USER }, "taken"),
        (
            RegistrationRequest {
                external_id: "app-user-32",
                identity: "short-pw",
                password: Some("short"),
                ..NAMED_USER
            },
            "password",
        ),
        (
            RegistrationRequest { external_id: "app-user-33", identity: "Upper", ..NAMED_USER },
            "invalid",
        ),
        (
            RegistrationRequest {
                external_id: "app-user-34",
                identity: "no-password",
                password: None,
                ..NAMED_USER
            },
            "invalid",
        ),
    ] {
        let request = RegistrationRequest { identity_kind: "username", ..request };
        let refusal =
            register_username(&pool, scope(0), request, &policy).await.expect_err(expected);
        match expected {
            "binding" => assert_matches!(refusal, RegistrationError::BindingConflict),
            "taken" => assert_matches!(refusal, RegistrationError::IdentityTaken),
            "password" => assert_matches!(refusal, RegistrationError::InvalidPassword(_)),
            _ => assert_matches!(refusal, RegistrationError::InvalidRequest),
        }
    }
    // The email entry point still refuses the kind.
    assert_matches!(
        register(
            &pool,
            scope(0),
            RegistrationRequest { external_id: "app-user-35", ..NAMED_USER },
            &policy
        )
        .await,
        Err(RegistrationError::InvalidRequest)
    );
    assert_eq!(counts(&pool).await, settled);

    // Nothing to verify, nothing to cancel: the name is its registrant's.
    assert_matches!(
        issue_verification(&pool, scope(0), receipt.user_id, ttl()).await.expect("issue"),
        Issue::NotFound
    );
    assert_matches!(
        cancel_registration(&pool, scope(0), NAMED_USER.external_id).await,
        Err(RegistrationError::AlreadyVerified)
    );
    assert_eq!(counts(&pool).await, settled);

    // The database also enforces the username contract for direct callers.
    for (name, hash) in [("no-hash", None), ("empty-hash", Some("")), ("Upper", Some("hash"))] {
        let direct = sqlx::query(
            "SELECT * FROM register_password_identity($1, $2, 'app-user-36', 'username', $3, $4, $5)",
        )
        .bind(ORG)
        .bind(APP)
        .bind(name)
        .bind(hash)
        .bind(&[7_u8; 32][..])
        .fetch_one(&pool)
        .await
        .expect_err("invalid username registration");
        assert_eq!(
            direct.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref(),
            Some("P1013")
        );
    }
    // An email registered beside it is unverified, exactly as before.
    assert_eq!(registered(&pool, NEW_USER).await.identity_state, IdentityState::Unverified);
    cleanup(&pool, &schema).await;
}
