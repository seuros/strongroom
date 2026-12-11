//! Recovery links and self-service password change against a real schema:
//! one-time use, expiry, policy refusals that change nothing, the sessions
//! each one ends or keeps, and the lock order they share with login,
//! rotation, verification, cancellation and issuing.

use super::*;
use strongroom_core::auth::login::LoginPolicy;
use strongroom_core::auth::password::hash_password;
use strongroom_core::auth::password_change::{
    PasswordChange, PasswordChangeError, change_password,
};
use strongroom_core::auth::recovery::{
    IssuedRecovery, Recover, RecoveryError, RecoveryIssue, complete_recovery, issue_recovery,
};
use strongroom_core::auth::registration::{
    RegistrationReceipt, RegistrationRequest, cancel_registration,
};
use strongroom_core::auth::replacement::{
    PasswordReplacement, ReplacementOutcome, replace_password,
};
use strongroom_core::auth::session::{
    SessionScope, load_session_in_scope, rotate_session_in_scope,
};
use strongroom_core::auth::verification::{Verify, consume_verification};
use strongroom_core::config::{PasswordPolicy, PasswordRefusal, RecoveryTtl, UnverifiedGrace};

use super::passwords::{attempt, wait_for_login};
use super::provision::{FIXTURE as IMPORT, import};
use super::registration::{
    BARE_USER, NEW_USER, NEW_USER_LOGIN, NEW_USER_PASSWORD, issued, registered, scope,
    while_a_login_holds_the_user,
};

const REPLACEMENT: &str = include_str!("../fixtures/replace_password.toml");
/// `NEW_USER`'s address as stored.
const ADDRESS: &str = "new.user@example.test";
const NEW_PASSWORD: &str = "staple battery horse";
const THIRD_PASSWORD: &str = "battery staple correct";
/// Another app of the seeded org.
const OTHER_APP: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00a2);
/// The fixture's legacy record: never a hash the kernel makes.
const LEGACY_BCRYPT: &str = super::passwords::LEGACY;
/// The layers that make a principal unusable, each with its blocking and
/// usable state.
const LAYERS: [(&str, &str, &str); 5] = [
    ("identities", "Disabled", "Verified"),
    ("accounts", "Suspended", "Active"),
    ("app_grants", "Revoked", "Granted"),
    ("apps", "Disabled", "Active"),
    ("credentials", "Revoked", "Active"),
];

async fn link(pool: &PgPool, identity: &str) -> IssuedRecovery {
    match issue_recovery(pool, scope(0), "email", identity, RecoveryTtl::default())
        .await
        .expect("issue")
    {
        RecoveryIssue::Issued(issued) => issued,
        other => panic!("expected a recovery link for {identity}, got {other:?}"),
    }
}

async fn recover(
    pool: &PgPool,
    issued: &IssuedRecovery,
    password: &str,
) -> Result<Recover, RecoveryError> {
    complete_recovery(pool, scope(0), &issued.token, password, &PasswordPolicy::default()).await
}

async fn change(
    pool: &PgPool,
    token: &SessionToken,
    current_password: &str,
    new_password: &str,
) -> Result<IssuedSession, PasswordChangeError> {
    change_in(pool, scope(0), token, current_password, new_password).await
}

async fn change_in(
    pool: &PgPool,
    scope: SessionScope,
    token: &SessionToken,
    current_password: &str,
    new_password: &str,
) -> Result<IssuedSession, PasswordChangeError> {
    let change = PasswordChange { current_password, new_password };
    change_password(pool, scope, token, change, sessions(), &PasswordPolicy::default()).await
}

async fn login_as(pool: &PgPool, password: &str) -> Result<LoginResult, Error> {
    let request = LoginRequest { password, ..NEW_USER_LOGIN };
    login_with_password(pool, request, SessionTtl::from_secs(3600).expect("ttl")).await
}

/// `NEW_USER`, registered and verified by its link.
async fn verified(pool: &PgPool) -> RegistrationReceipt {
    let receipt = registered(pool, NEW_USER).await;
    let token = issued(pool, receipt.user_id).await;
    consume_verification(pool, scope(0), &token).await.expect("verify");
    receipt
}

async fn token_state(pool: &PgPool, token_id: Uuid) -> String {
    sqlx::query_scalar("SELECT state FROM tokens WHERE id = $1")
        .bind(token_id)
        .fetch_one(pool)
        .await
        .expect("token state")
}

/// Each password credential of `user` as `(state, is Argon2id)`, oldest first.
async fn credentials(pool: &PgPool, user: Uuid) -> Vec<(String, bool)> {
    sqlx::query_as(
        "SELECT state, secret_hash LIKE '$argon2id$%' FROM credentials
         WHERE user_id = $1 ORDER BY created_at, id",
    )
    .bind(user)
    .fetch_all(pool)
    .await
    .expect("credentials")
}

/// `(event type, meta)` of every event naming `user`, in commit order.
async fn events_of(pool: &PgPool, user: Uuid) -> Vec<(String, serde_json::Value)> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT event_type, meta::text FROM events WHERE user_id = $1 ORDER BY xact_id, id",
    )
    .bind(user)
    .fetch_all(pool)
    .await
    .expect("events");
    rows.into_iter()
        .map(|(kind, meta)| {
            (
                kind,
                meta.map_or(serde_json::Value::Null, |meta| {
                    serde_json::from_str(&meta).expect("meta")
                }),
            )
        })
        .collect()
}

/// Runs `held` in a transaction that stays open until `follower` waits on it,
/// then commits it and returns what `follower` got. A follower that never
/// waits fails the test: it would not have serialized with `held`.
async fn while_held<T>(
    pool: &PgPool,
    held: sqlx::query::Query<'static, sqlx::Postgres, sqlx::postgres::PgArguments>,
    follower: impl std::future::Future<Output = T>,
) -> T {
    let mut tx = pool.begin().await.expect("held transaction");
    let blocker: i32 =
        sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *tx).await.expect("PID");
    held.execute(&mut *tx).await.expect("held operation");
    let (result, ()) = tokio::join!(follower, async {
        wait_for_login(pool, blocker).await;
        tx.commit().await.expect("commit the held operation");
    });
    result
}

/// A link of `kind` inserted with a digest the test knows, so the SQL functions
/// can run inside a transaction the test holds open.
async fn raw_token(pool: &PgPool, kind: &str, user: Uuid, identity: Uuid, digest: [u8; 32]) {
    sqlx::query(
        "INSERT INTO tokens (user_id, org_id, app_id, identity_id, kind, state, token_digest,
                             expires_at)
         VALUES ($1, $2, $3, $4, $5, 'Issued', $6, clock_timestamp() + interval '1 hour')",
    )
    .bind(user)
    .bind(ORG)
    .bind(APP)
    .bind(identity)
    .bind(kind)
    .bind(&digest[..])
    .execute(pool)
    .await
    .expect("known link");
}

async fn raw_link(pool: &PgPool, user: Uuid, identity: Uuid, digest: [u8; 32]) {
    raw_token(pool, "recovery", user, identity, digest).await;
}

/// The SQL completion alone, without the lock-free look the kernel takes
/// first: it waits on locks another transaction holds.
async fn complete_raw(pool: &PgPool, digest: [u8; 32], hash: &str) -> String {
    sqlx::query_scalar("SELECT outcome FROM complete_recovery($1, $2, $3, $4)")
        .bind(ORG)
        .bind(APP)
        .bind(digest.to_vec())
        .bind(hash.to_owned())
        .fetch_one(pool)
        .await
        .expect("complete")
}

fn completing(
    digest: [u8; 32],
    hash: &str,
) -> sqlx::query::Query<'static, sqlx::Postgres, sqlx::postgres::PgArguments> {
    sqlx::query("SELECT * FROM complete_recovery($1, $2, $3, $4)")
        .bind(ORG)
        .bind(APP)
        .bind(digest.to_vec())
        .bind(hash.to_owned())
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_recovery_link_replaces_the_password_once_and_ends_every_session_in_the_namespace() {
    let (pool, schema) = seeded_database("recover").await;
    let receipt = verified(&pool).await;
    let first = login_as(&pool, NEW_USER_PASSWORD).await.expect("login");
    let second = login_as(&pool, NEW_USER_PASSWORD).await.expect("another family");
    let successor = rotated(
        rotate_session_in_scope(&pool, &first.token, sessions(), scope(0)).await.expect("rotate"),
    );
    // Any spelling the stored address shares finds it.
    let earlier = link(&pool, " New.User@EXAMPLE.test ").await;
    let current = link(&pool, ADDRESS).await;
    assert_eq!((current.user_id, current.identity_id), (receipt.user_id, receipt.identity_id));
    assert_eq!(
        token_state(&pool, earlier.token_id).await,
        "Revoked",
        "a new link revokes the last"
    );
    for issued in [&earlier, &current] {
        let wire = issued.token.expose();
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

    // A refused password and a revoked or foreign link change nothing.
    assert_matches!(
        recover(&pool, &current, "short").await,
        Err(RecoveryError::InvalidPassword(PasswordRefusal::TooShort))
    );
    assert_eq!(recover(&pool, &earlier, NEW_PASSWORD).await.expect("revoked"), Recover::Invalid);
    let foreign = SessionScope { app_id: Uuid::max(), ..scope(0) };
    let policy = PasswordPolicy::default();
    assert_eq!(
        complete_recovery(&pool, foreign, &current.token, NEW_PASSWORD, &policy).await.expect("x"),
        Recover::Invalid
    );
    assert_eq!(token_state(&pool, current.token_id).await, "Issued");
    load_session_in_scope(&pool, &second.token, scope(0)).await.expect("untouched so far");

    assert_eq!(recover(&pool, &current, NEW_PASSWORD).await.expect("recover"), Recover::Recovered);
    assert_eq!(recover(&pool, &current, NEW_PASSWORD).await.expect("again"), Recover::Invalid);
    assert_eq!(token_state(&pool, current.token_id).await, "Consumed");
    for token in [&first.token, &second.token, &successor.token] {
        assert_matches!(
            load_session_in_scope(&pool, token, scope(0)).await,
            Err(Error::Auth(AuthError::SessionNotFound))
        );
    }
    let states: Vec<String> =
        sqlx::query_scalar("SELECT state FROM sessions WHERE user_id = $1 ORDER BY issued_at")
            .bind(receipt.user_id)
            .fetch_all(&pool)
            .await
            .expect("session states");
    assert_eq!(states, ["Revoked", "Revoked", "Revoked"], "every family, rotated rows included");
    assert_matches!(
        login_as(&pool, NEW_USER_PASSWORD).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    assert!(login_as(&pool, NEW_PASSWORD).await.expect("new password").identity_verified);
    assert_eq!(
        credentials(&pool, receipt.user_id).await,
        [("Revoked".to_owned(), true), ("Active".to_owned(), true)]
    );

    let events = events_of(&pool, receipt.user_id).await;
    let kinds: Vec<&str> = events.iter().map(|(kind, _)| kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "Register",
            "VerificationIssue",
            "IdentityVerify",
            "RecoveryIssue",
            "RecoveryIssue",
            "RecoveryComplete",
            "Revoke",
            "Revoke",
            "Revoke",
        ]
    );
    let complete = &events[5].1;
    assert_eq!(complete["token_id"], current.token_id.to_string());
    assert!(complete["revoked_credential_id"].is_string());
    assert!(events[6..].iter().all(|(_, meta)| meta["reason"] == "recovery"), "{events:?}");
    let text = format!("{events:?}");
    let wire = current.token.expose();
    for secret in [&wire[..], &wire[5..], NEW_PASSWORD, "$argon2"] {
        assert!(!text.contains(secret), "{secret} reached an event");
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_refuses_unverified_identities_and_reaches_imported_principals() {
    let (pool, schema) = seeded_database("recoverunverified").await;
    let receipt = registered(&pool, NEW_USER).await;
    let pending = issued(&pool, receipt.user_id).await;
    let events = event_types(&pool).await;
    // Whoever registered an unverified address may not own it: recovering it
    // would hand the mailbox's owner whatever the registrant prepared.
    assert_matches!(
        issue_recovery(&pool, scope(0), "email", ADDRESS, RecoveryTtl::default()).await,
        Ok(RecoveryIssue::Unverified)
    );
    assert_eq!(event_types(&pool).await, events, "a refusal writes nothing");
    let links: i64 = sqlx::query_scalar("SELECT count(*) FROM tokens WHERE kind = 'recovery'")
        .fetch_one(&pool)
        .await
        .expect("links");
    assert_eq!(links, 0);
    // Once its link proves the mailbox, the identity recovers like any other.
    assert_eq!(
        consume_verification(&pool, scope(0), &pending).await.expect("verify"),
        Verify::Verified
    );
    let recovery = link(&pool, ADDRESS).await;
    assert_eq!(recover(&pool, &recovery, NEW_PASSWORD).await.expect("recover"), Recover::Recovered);
    assert!(login_as(&pool, NEW_PASSWORD).await.expect("verified login").identity_verified);

    // An imported principal: its bcrypt password goes, Argon2id comes, and
    // the operator's replacement still finds it through its receipt.
    let imported = import(&pool, IMPORT, true).await;
    let recovery = link(&pool, "imported@example.test").await;
    assert_eq!(recovery.user_id, imported.user_id);
    assert_eq!(recover(&pool, &recovery, NEW_PASSWORD).await.expect("recover"), Recover::Recovered);
    assert_matches!(
        attempt(&pool, "imported@example.test", "legacy-pässword").await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    attempt(&pool, "imported@example.test", NEW_PASSWORD).await.expect("recovered password");
    let recovered: Uuid =
        sqlx::query_scalar("SELECT id FROM credentials WHERE user_id = $1 AND state = 'Active'")
            .bind(imported.user_id)
            .fetch_one(&pool)
            .await
            .expect("active credential");
    let pending = link(&pool, "imported@example.test").await;
    let replacement = PasswordReplacement::from_toml(REPLACEMENT).expect("replacement");
    assert_matches!(
        replace_password(&pool, &replacement, true).await,
        Ok(ReplacementOutcome::Replaced { revoked_credential_id, .. })
            if revoked_credential_id == recovered
    );
    attempt(&pool, "imported@example.test", "replaced-pässword").await.expect("replaced");
    assert_eq!(token_state(&pool, pending.token_id).await, "Revoked", "a replacement ends links");
    cleanup(&pool, &schema).await;
}

async fn event_types(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT event_type FROM events ORDER BY at, id")
        .fetch_all(pool)
        .await
        .expect("events")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_link_issued_for_an_unverified_identity_before_version_twelve_is_refused() {
    let (pool, schema) = database("recoverlegacy").await;
    genuine_version(&pool, &schema, 11).await;
    seed(&pool).await;
    let receipt = registered(&pool, NEW_USER).await;
    // Version 11 still issued links for unverified identities.
    let recovery = link(&pool, ADDRESS).await;
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade"),
        MigrationOutcome::Upgraded { from: 11, to: migrations::LATEST_VERSION }
    );
    assert_eq!(recover(&pool, &recovery, NEW_PASSWORD).await.expect("recover"), Recover::Invalid);
    let (state, credentials): (String, i64) = sqlx::query_as(
        "SELECT i.state, (SELECT count(*) FROM credentials c WHERE c.user_id = i.user_id)
         FROM identities i WHERE i.id = $1",
    )
    .bind(receipt.identity_id)
    .fetch_one(&pool)
    .await
    .expect("identity");
    assert_eq!((state.as_str(), credentials), ("Unverified", 1), "nothing changed");
    assert_eq!(token_state(&pool, recovery.token_id).await, "Issued");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_links_are_refused_for_unusable_principals_and_refusals_change_nothing() {
    let (pool, schema) = seeded_database("recoverrefused").await;
    let ttl = RecoveryTtl::default();
    let find = async |kind: &str, identity: &str, scope: SessionScope| {
        issue_recovery(&pool, scope, kind, identity, ttl).await
    };
    assert_matches!(
        find("email", "nobody@example.test", scope(0)).await,
        Ok(RecoveryIssue::NotFound)
    );
    assert_matches!(
        find("email", "user@example.com", SessionScope { app_id: Uuid::max(), ..scope(0) }).await,
        Ok(RecoveryIssue::NotFound)
    );
    for (kind, identity) in [("username", "user@example.com"), ("email", ""), ("email", "a\u{7}b")]
    {
        assert_matches!(
            find(kind, identity, scope(0)).await,
            Err(RecoveryError::InvalidRequest),
            "{kind} {identity:?}"
        );
    }
    let tokens = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM tokens").fetch_one(&pool).await.expect("tokens")
    };
    assert_eq!(tokens().await, 0, "refusals write nothing");

    // The seeded principal, made unusable one layer at a time: no new link,
    // and a link issued before the change completes nothing.
    let set = async |table: &str, state: &str| {
        let filter = if table == "apps" {
            format!("id = '{APP}'")
        } else if table == "identities" {
            format!("id = '{IDENTITY}'")
        } else {
            format!("user_id = '{USER}'")
        };
        sqlx::raw_sql(AssertSqlSafe(format!(
            "UPDATE {table} SET state = '{state}' WHERE {filter}"
        )))
        .execute(&pool)
        .await
        .expect("layer state");
    };
    for (table, blocked, usable) in LAYERS {
        let issued = link(&pool, "user@example.com").await;
        set(table, blocked).await;
        assert_matches!(
            find("email", "user@example.com", scope(0)).await,
            Ok(RecoveryIssue::NotFound),
            "{table}"
        );
        assert_eq!(recover(&pool, &issued, NEW_PASSWORD).await.expect(table), Recover::Invalid);
        assert_eq!(token_state(&pool, issued.token_id).await, "Issued", "{table}");
        set(table, usable).await;
    }
    assert_eq!(credentials(&pool, USER).await, [("Active".to_owned(), true)]);
    attempt(&pool, "user@example.com", "password123").await.expect("the seed password holds");

    let expired = link(&pool, "user@example.com").await;
    sqlx::query(
        "UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second' WHERE id = $1",
    )
    .bind(expired.token_id)
    .execute(&pool)
    .await
    .expect("expire");
    assert_eq!(recover(&pool, &expired, NEW_PASSWORD).await.expect("expired"), Recover::Expired);
    assert_eq!(token_state(&pool, expired.token_id).await, "Issued");

    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_functions_recheck_under_their_locks_refuse_foreign_hashes_and_stay_private() {
    let (pool, schema) = seeded_database("recoverfunctions").await;
    // The function re-checks under its locks what the lock-free look saw.
    raw_link(&pool, USER, IDENTITY, [3; 32]).await;
    sqlx::query("UPDATE tokens SET expires_at = clock_timestamp() - interval '1 second'")
        .execute(&pool)
        .await
        .expect("expire the known link");
    let hash = hash_password(NEW_PASSWORD).await.expect("hash");
    for (digest, expected) in [(vec![3u8; 32], "expired"), (vec![3u8; 31], "invalid")] {
        let outcome: String =
            sqlx::query_scalar("SELECT outcome FROM complete_recovery($1, $2, $3, $4)")
                .bind(ORG)
                .bind(APP)
                .bind(digest)
                .bind(&hash)
                .fetch_one(&pool)
                .await
                .expect("outcome");
        assert_eq!(outcome, expected);
    }
    let refused = sqlx::query("SELECT * FROM complete_recovery($1, $2, $3, $4)")
        .bind(ORG)
        .bind(APP)
        .bind(&[3u8; 32][..])
        .bind(LEGACY_BCRYPT)
        .execute(&pool)
        .await
        .expect_err("a bcrypt hash is not the kernel's");
    assert_eq!(
        refused.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref(),
        Some("P1012")
    );
    // A session issued with an account-wide password while the identity now
    // has a bound one of its own: a login verifies the bound one, so changing
    // the session's would change nothing a login uses.
    let account_wide: Uuid = sqlx::query_scalar(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, NULL, 'password', 'Active', $2) RETURNING id",
    )
    .bind(USER)
    .bind(&*SEED_HASH)
    .fetch_one(&pool)
    .await
    .expect("account-wide credential");
    let stale = preexisting_bound_session(&pool, USER, IDENTITY, account_wide).await;
    load_session(&pool, &stale).await.expect("its credential is active");
    assert_matches!(
        change(&pool, &stale, "password123", NEW_PASSWORD).await,
        Err(PasswordChangeError::CredentialChanged)
    );
    let next = SessionToken::generate().expect("next");
    let outcome = |credential: Uuid, token: &SessionToken, grace: i64| {
        sqlx::query_scalar::<_, String>(
            "SELECT outcome FROM change_password($1, $2, $3, $4, $5, $6, 3600, 2592000, $7)",
        )
        .bind(token.digest().as_bytes().to_vec())
        .bind(next.digest().as_bytes().to_vec())
        .bind(ORG)
        .bind(APP)
        .bind(credential)
        .bind(hash.clone())
        .bind(grace)
    };
    let refused = outcome(account_wide, &stale, 0).fetch_one(&pool).await.expect("outcome");
    assert_eq!(refused, "credential_changed", "re-checked under the locks");
    // An unverified identity inside its grace: the function refuses it too.
    let squatted =
        RegistrationRequest { external_id: "app-user-8", identity: "x@example.test", ..NEW_USER };
    let squat = registered(&pool, squatted).await;
    let squatter_credential: Uuid =
        sqlx::query_scalar("SELECT id FROM credentials WHERE user_id = $1")
            .bind(squat.user_id)
            .fetch_one(&pool)
            .await
            .expect("credential");
    let held =
        preexisting_bound_session(&pool, squat.user_id, squat.identity_id, squatter_credential)
            .await;
    let refused =
        outcome(squatter_credential, &held, 3600).fetch_one(&pool).await.expect("outcome");
    assert_eq!(refused, "identity_unverified");
    assert_eq!(credentials(&pool, squat.user_id).await, [("Active".to_owned(), true)]);
    for function in [
        "issue_recovery_token(uuid,uuid,text,text,bytea,bigint)",
        "complete_recovery(uuid,uuid,bytea,text)",
        "change_password(bytea,bytea,uuid,uuid,uuid,text,bigint,bigint,bigint)",
    ] {
        assert!(!publicly_executable(&pool, function).await, "{function}");
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_password_change_keeps_the_caller_and_ends_every_other_family() {
    let (pool, schema) = seeded_database("change").await;
    let receipt = verified(&pool).await;
    let caller = login_as(&pool, NEW_USER_PASSWORD).await.expect("caller");
    let other = login_as(&pool, NEW_USER_PASSWORD).await.expect("another family");
    let outstanding = link(&pool, ADDRESS).await;
    let live = async |token: &SessionToken| load_session_in_scope(&pool, token, scope(0)).await;

    // A wrong current password, a refused new one or a session that is not
    // live here changes nothing at all.
    assert_matches!(
        change(&pool, &caller.token, "not the password", NEW_PASSWORD).await,
        Err(PasswordChangeError::InvalidCredentials)
    );
    assert_matches!(
        change(&pool, &caller.token, NEW_USER_PASSWORD, "short").await,
        Err(PasswordChangeError::InvalidPassword(PasswordRefusal::TooShort))
    );
    let unknown = SessionToken::generate().expect("token");
    assert_matches!(
        change(&pool, &unknown, NEW_USER_PASSWORD, NEW_PASSWORD).await,
        Err(PasswordChangeError::InvalidSession)
    );
    let foreign = SessionScope { org_id: Uuid::max(), ..scope(0) };
    assert_matches!(
        change_in(&pool, foreign, &caller.token, NEW_USER_PASSWORD, NEW_PASSWORD).await,
        Err(PasswordChangeError::InvalidSession)
    );
    live(&caller.token).await.expect("refusals keep the caller's session");
    live(&other.token).await.expect("and every other one");
    assert_eq!(credentials(&pool, receipt.user_id).await.len(), 1);

    let changed =
        change(&pool, &caller.token, NEW_USER_PASSWORD, NEW_PASSWORD).await.expect("change");
    assert_eq!(changed.session.user_id, receipt.user_id);
    assert!(changed.session.identity_verified);
    assert_eq!(live(&changed.token).await.expect("the caller continues"), changed.session);
    for retired in [&caller.token, &other.token] {
        assert_matches!(live(retired).await, Err(Error::Auth(AuthError::SessionNotFound)));
    }
    let lineage: (bool, bool, String, String) = sqlx::query_as(
        "SELECT n.family_id = o.family_id, n.root_issued_at = o.root_issued_at, o.state,
                (SELECT state FROM sessions WHERE id = $3)
         FROM sessions n, sessions o WHERE n.id = $1 AND o.id = $2",
    )
    .bind(changed.session.session_id)
    .bind(caller.session_id)
    .bind(other.session_id)
    .fetch_one(&pool)
    .await
    .expect("lineage");
    assert_eq!(lineage, (true, true, "Rotated".to_owned(), "Revoked".to_owned()));
    // The link reaches only the mailbox's owner; a password or a session may be
    // someone else's, so a change never takes it away.
    assert_eq!(token_state(&pool, outstanding.token_id).await, "Issued");
    assert_matches!(
        login_as(&pool, NEW_USER_PASSWORD).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    login_as(&pool, NEW_PASSWORD).await.expect("the new password");
    let events = events_of(&pool, receipt.user_id).await;
    let (_, meta) = events.iter().find(|(kind, _)| kind == "PasswordChange").expect("event");
    assert_eq!(meta["session_id"], changed.session.session_id.to_string());
    assert!(meta["revoked_credential_id"].is_string());
    let revocations: Vec<&serde_json::Value> =
        events.iter().filter(|(kind, _)| kind == "Revoke").map(|(_, meta)| meta).collect();
    assert_eq!(revocations.len(), 1, "only the other family: {events:?}");
    assert_eq!(revocations[0]["reason"], "password_change");
    // Presenting the retired token is reuse: the family ends, successor too.
    assert_matches!(
        rotate_session_in_scope(&pool, &caller.token, sessions(), scope(0)).await.expect("reuse"),
        Rotation::Denied
    );
    assert_matches!(live(&changed.token).await, Err(Error::Auth(AuthError::SessionNotFound)));
    assert_eq!(
        recover(&pool, &outstanding, THIRD_PASSWORD).await.expect("recover"),
        Recover::Recovered
    );
    login_as(&pool, THIRD_PASSWORD).await.expect("the mailbox's owner has the last word");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn imported_and_graced_principals_change_their_passwords_the_same_way() {
    let (pool, schema) = seeded_database("changeprincipals").await;
    // An imported bcrypt password changes like a registered one. An unverified
    // identity, inside its grace or not, has no proven owner: its password
    // cannot be changed this way, and nothing changes.
    import(&pool, IMPORT, true).await;
    let imported = attempt(&pool, "imported@example.test", "legacy-pässword").await.expect("login");
    change(&pool, &imported.token, "legacy-pässword", NEW_PASSWORD).await.expect("imported");
    attempt(&pool, "imported@example.test", NEW_PASSWORD).await.expect("changed");
    let graced =
        RegistrationRequest { external_id: "app-user-8", identity: "x@example.test", ..NEW_USER };
    registered(&pool, graced).await;
    let policy = LoginPolicy {
        ttl: SessionTtl::from_secs(3600).expect("ttl"),
        unverified_grace: UnverifiedGrace::try_from(1).expect("grace"),
    };
    let request = LoginRequest { identity: "x@example.test", ..NEW_USER_LOGIN };
    let session = login_with_password(&pool, request, policy).await.expect("graced login");
    assert_matches!(
        change_in(&pool, scope(0), &session.token, NEW_USER_PASSWORD, NEW_PASSWORD).await,
        Err(PasswordChangeError::InvalidSession),
        "outside the grace the session is not live"
    );
    assert_matches!(
        change_in(&pool, scope(1), &session.token, NEW_USER_PASSWORD, NEW_PASSWORD).await,
        Err(PasswordChangeError::IdentityUnverified)
    );
    load_session_in_scope(&pool, &session.token, scope(1)).await.expect("the session is kept");
    let request = LoginRequest { identity: "x@example.test", ..NEW_USER_LOGIN };
    login_with_password(&pool, request, policy).await.expect("the password is unchanged");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_and_change_serialize_with_login_on_the_user_in_either_order() {
    let (pool, schema) = seeded_database("recoverlogin").await;
    let receipt = verified(&pool).await;

    // Login first, holding the user; each operation queues behind it.
    let ttl = RecoveryTtl::default();
    let issued =
        while_a_login_holds_the_user(&pool, issue_recovery(&pool, scope(0), "email", ADDRESS, ttl))
            .await
            .expect("issue after the login");
    let RecoveryIssue::Issued(issued) = issued else { panic!("expected a link") };
    let recovered =
        while_a_login_holds_the_user(&pool, recover(&pool, &issued, NEW_PASSWORD)).await;
    assert_eq!(recovered.expect("recover after the login"), Recover::Recovered);
    let session = login_as(&pool, NEW_PASSWORD).await.expect("login");
    let changed = while_a_login_holds_the_user(
        &pool,
        change(&pool, &session.token, NEW_PASSWORD, THIRD_PASSWORD),
    )
    .await
    .expect("change after the login");

    // Each operation first: a login that verified the old password from its
    // lock-free snapshot waits on the user row, then sees the new credential.
    let hash = hash_password(NEW_PASSWORD).await.expect("hash");
    raw_link(&pool, receipt.user_id, receipt.identity_id, [5; 32]).await;
    let login =
        while_held(&pool, completing([5; 32], &hash), login_as(&pool, THIRD_PASSWORD)).await;
    assert_matches!(login, Err(Error::Auth(AuthError::InvalidCredentials)));
    let session = login_as(&pool, NEW_PASSWORD).await.expect("recovered password");
    let credential: Uuid = sqlx::query_scalar("SELECT credential_id FROM sessions WHERE id = $1")
        .bind(session.session_id)
        .fetch_one(&pool)
        .await
        .expect("credential");
    let successor = SessionToken::generate().expect("successor");
    let changing =
        sqlx::query("SELECT * FROM change_password($1, $2, $3, $4, $5, $6, 3600, 2592000, 0)")
            .bind(session.token.digest().as_bytes().to_vec())
            .bind(successor.digest().as_bytes().to_vec())
            .bind(ORG)
            .bind(APP)
            .bind(credential)
            .bind(hash_password(THIRD_PASSWORD).await.expect("hash"));
    let login = while_held(&pool, changing, login_as(&pool, NEW_PASSWORD)).await;
    assert_matches!(login, Err(Error::Auth(AuthError::InvalidCredentials)));
    load_session_in_scope(&pool, &successor, scope(0)).await.expect("the held change's session");
    assert_matches!(
        load_session_in_scope(&pool, &changed.token, scope(0)).await,
        Err(Error::Auth(AuthError::SessionNotFound)),
        "the held recovery ended the earlier change's session"
    );
    login_as(&pool, THIRD_PASSWORD).await.expect("the changed password");
    cleanup(&pool, &schema).await;
}

/// A rotation of `token` that has locked its session row and, by the time
/// `held` holds the user row, wants a key-share lock on it for the successor
/// it inserts. Returns the successor's token once both have committed.
async fn rotation_parked_behind(
    pool: &PgPool,
    token: &SessionToken,
    held: sqlx::query::Query<'static, sqlx::Postgres, sqlx::postgres::PgArguments>,
) -> SessionToken {
    let mut rotation = pool.begin().await.expect("rotation");
    let presented: (Uuid, Uuid, Uuid, Uuid, Uuid) = sqlx::query_as(
        "SELECT id, user_id, credential_id, identity_id, family_id FROM sessions
         WHERE token_digest = $1 FOR UPDATE",
    )
    .bind(&token.digest().as_bytes()[..])
    .fetch_one(&mut *rotation)
    .await
    .expect("the rotation's session lock");
    let successor = SessionToken::generate().expect("successor");
    let digest = successor.digest().as_bytes().to_vec();
    let inserted = while_held(pool, held, async {
        sqlx::query("UPDATE sessions SET state = 'Rotated' WHERE id = $1")
            .bind(presented.0)
            .execute(&mut *rotation)
            .await
            .expect("retire the presented session");
        sqlx::query(
            "INSERT INTO sessions (user_id, org_id, app_id, state, token_digest, credential_id,
                                   identity_id, family_id, expires_at)
             VALUES ($1, $2, $3, 'Issued', $4, $5, $6, $7, clock_timestamp() + interval '1 hour')",
        )
        .bind(presented.1)
        .bind(ORG)
        .bind(APP)
        .bind(digest)
        .bind(presented.2)
        .bind(presented.3)
        .bind(presented.4)
        .execute(&mut *rotation)
        .await
    })
    .await;
    inserted.expect("the successor, inserted once the user row is free");
    rotation.commit().await.expect("rotation committed");
    successor
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_and_change_step_around_a_rotation_in_flight_whose_successor_never_authenticates()
{
    let (pool, schema) = seeded_database("recoverrotate").await;
    let receipt = verified(&pool).await;
    let live = async |token: &SessionToken| load_session_in_scope(&pool, token, scope(0)).await;
    // A rotation holding its session row no longer blocks a recovery (nor a
    // change): it is stepped around, never waited on or failed for.
    let rotating = login_as(&pool, NEW_USER_PASSWORD).await.expect("a session being rotated");
    let other = login_as(&pool, NEW_USER_PASSWORD).await.expect("another session");
    let issued = link(&pool, ADDRESS).await;
    let mut rotation = pool.begin().await.expect("rotation");
    sqlx::query("SELECT 1 FROM sessions WHERE token_digest = $1 FOR UPDATE")
        .bind(&rotating.token.digest().as_bytes()[..])
        .execute(&mut *rotation)
        .await
        .expect("the rotation's session lock");
    assert_eq!(recover(&pool, &issued, NEW_PASSWORD).await.expect("recover"), Recover::Recovered);
    rotation.rollback().await.expect("rotation done");
    let states: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, state FROM sessions WHERE id = ANY($1) ORDER BY issued_at")
            .bind(vec![rotating.session_id, other.session_id])
            .fetch_all(&pool)
            .await
            .expect("states");
    assert_eq!(
        states,
        [(rotating.session_id, "Issued".to_owned()), (other.session_id, "Revoked".to_owned())],
        "the locked row was skipped, the other revoked"
    );
    for token in [&rotating.token, &other.token] {
        assert_matches!(live(token).await, Err(Error::Auth(AuthError::SessionNotFound)));
    }

    // The worst case: the rotation parks on the user row the recovery holds,
    // then inserts its successor after the recovery commits. The successor is
    // bound to the credential the recovery revoked.
    let session = login_as(&pool, NEW_PASSWORD).await.expect("login");
    raw_link(&pool, receipt.user_id, receipt.identity_id, [9; 32]).await;
    let hash = hash_password(THIRD_PASSWORD).await.expect("hash");
    let successor = rotation_parked_behind(&pool, &session.token, completing([9; 32], &hash)).await;
    assert_matches!(live(&successor).await, Err(Error::Auth(AuthError::SessionNotFound)));
    assert_matches!(
        rotate_session_in_scope(&pool, &successor, sessions(), scope(0)).await.expect("rotate"),
        Rotation::Denied
    );

    // The same for a change: the caller continues, the parked rotation's
    // successor of another family never authenticates.
    let caller = login_as(&pool, THIRD_PASSWORD).await.expect("caller");
    let rotating = login_as(&pool, THIRD_PASSWORD).await.expect("rotating");
    let credential: Uuid = sqlx::query_scalar("SELECT credential_id FROM sessions WHERE id = $1")
        .bind(caller.session_id)
        .fetch_one(&pool)
        .await
        .expect("credential");
    let next = SessionToken::generate().expect("next");
    let changing =
        sqlx::query("SELECT * FROM change_password($1, $2, $3, $4, $5, $6, 3600, 2592000, 0)")
            .bind(caller.token.digest().as_bytes().to_vec())
            .bind(next.digest().as_bytes().to_vec())
            .bind(ORG)
            .bind(APP)
            .bind(credential)
            .bind(hash_password(NEW_PASSWORD).await.expect("hash"));
    let successor = rotation_parked_behind(&pool, &rotating.token, changing).await;
    assert_matches!(live(&successor).await, Err(Error::Auth(AuthError::SessionNotFound)));
    live(&next).await.expect("the caller continues");

    // The caller's own row mid-rotation is the one lock a change refuses on:
    // only the caller's own concurrent request holds it. Nothing changes.
    let mut own = pool.begin().await.expect("own rotation");
    sqlx::query("SELECT 1 FROM sessions WHERE token_digest = $1 FOR UPDATE")
        .bind(&next.digest().as_bytes()[..])
        .execute(&mut *own)
        .await
        .expect("the caller's own session lock");
    match change(&pool, &next, NEW_PASSWORD, THIRD_PASSWORD).await {
        Err(PasswordChangeError::Core(Error::Db(error))) => assert_eq!(
            error.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref(),
            Some("55P03")
        ),
        other => panic!("expected lock_not_available, got {other:?}"),
    }
    own.rollback().await.expect("own rotation done");
    change(&pool, &next, NEW_PASSWORD, THIRD_PASSWORD).await.expect("the retry goes through");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_and_change_end_sessions_in_every_app_of_the_org_whatever_their_credential() {
    let (pool, schema) = seeded_database("recoverorg").await;
    let receipt = verified(&pool).await;
    // Another app of the same org, and a second identity of the same user
    // with a credential of its own (only SQL makes those).
    let alias_hash = hash_password(NEW_PASSWORD).await.expect("hash");
    sqlx::query(
        "WITH app AS (
             INSERT INTO apps (id, org_id, name) VALUES ($1, $2, 'Another app') RETURNING id
         ), granted AS (
             INSERT INTO app_grants (user_id, app_id, state) SELECT $3, id, 'Granted' FROM app
         ), alias AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             VALUES ($2, $3, 'email', 'alias@example.test', 'Verified') RETURNING id
         )
         INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         SELECT $3, id, 'password', 'Active', $4 FROM alias",
    )
    .bind(OTHER_APP)
    .bind(ORG)
    .bind(receipt.user_id)
    .bind(&alias_hash)
    .execute(&pool)
    .await
    .expect("another app and identity");
    let ttl = SessionTtl::from_secs(3600).expect("ttl");
    let elsewhere = async |password: &str| {
        let request = LoginRequest { app_id: OTHER_APP, password, ..NEW_USER_LOGIN };
        login_with_password(&pool, request, ttl).await.expect("login to another app")
    };
    let alias = async || {
        let request = LoginRequest {
            identity: "alias@example.test",
            password: NEW_PASSWORD,
            ..NEW_USER_LOGIN
        };
        login_with_password(&pool, request, ttl).await.expect("login as the alias")
    };
    let ended = async |session: &LoginResult| -> (String, Option<Uuid>) {
        sqlx::query_as(
            "SELECT s.state, (SELECT e.app_id FROM events e WHERE e.subject_id = s.id
                              AND e.event_type = 'Revoke')
             FROM sessions s WHERE s.id = $1",
        )
        .bind(session.session_id)
        .fetch_one(&pool)
        .await
        .expect("session")
    };

    let other_app = elsewhere(NEW_USER_PASSWORD).await;
    let aliased = alias().await;
    let issued = link(&pool, ADDRESS).await;
    assert_eq!(recover(&pool, &issued, THIRD_PASSWORD).await.expect("recover"), Recover::Recovered);
    assert_eq!(ended(&other_app).await, ("Revoked".to_owned(), Some(OTHER_APP)));
    assert_eq!(ended(&aliased).await, ("Revoked".to_owned(), Some(APP)));
    assert_matches!(
        load_session(&pool, &aliased.token).await,
        Err(Error::Auth(AuthError::SessionNotFound)),
        "its own credential is untouched, the session ends all the same"
    );

    let caller = login_as(&pool, THIRD_PASSWORD).await.expect("caller");
    let other_app = elsewhere(THIRD_PASSWORD).await;
    let aliased = alias().await;
    let changed = change(&pool, &caller.token, THIRD_PASSWORD, NEW_PASSWORD).await.expect("change");
    assert_eq!(ended(&other_app).await, ("Revoked".to_owned(), Some(OTHER_APP)));
    assert_eq!(ended(&aliased).await, ("Revoked".to_owned(), Some(APP)));
    load_session_in_scope(&pool, &changed.token, scope(0)).await.expect("the caller continues");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_serializes_with_verification_cancellation_and_issuing_in_either_order() {
    let (pool, schema) = seeded_database("recoverorder").await;
    let hash = hash_password(NEW_PASSWORD).await.expect("hash");

    // Confirming a verification link first: a recovery link issued before
    // version 12 for the unverified identity waits on the user, then completes
    // against the identity the confirmation verified.
    let receipt = registered(&pool, NEW_USER).await;
    raw_link(&pool, receipt.user_id, receipt.identity_id, [5; 32]).await;
    raw_token(&pool, "verification", receipt.user_id, receipt.identity_id, [1; 32]).await;
    let confirming = sqlx::query("SELECT * FROM consume_verification_token($1, $2, $3)")
        .bind(ORG)
        .bind(APP)
        .bind(vec![1u8; 32]);
    let recovered = while_held(&pool, confirming, complete_raw(&pool, [5; 32], &hash)).await;
    assert_eq!(recovered, "recovered");
    let verifications: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type = 'IdentityVerify' AND identity_id = $1",
    )
    .bind(receipt.identity_id)
    .fetch_one(&pool)
    .await
    .expect("verify events");
    assert_eq!(verifications, 1, "verified once, by the confirmation");

    // Recovery first: it refuses the unverified identity and changes nothing,
    // so a verification link confirmed behind it still verifies.
    let other =
        RegistrationRequest { external_id: "app-user-8", identity: "x@example.test", ..NEW_USER };
    let second = registered(&pool, other).await;
    let link_token = issued(&pool, second.user_id).await;
    raw_link(&pool, second.user_id, second.identity_id, [2; 32]).await;
    let confirmed = while_held(
        &pool,
        completing([2; 32], &hash),
        consume_verification(&pool, scope(0), &link_token),
    )
    .await;
    assert_eq!(confirmed.expect("confirm"), Verify::Verified);
    assert_eq!(
        credentials(&pool, second.user_id).await,
        [("Active".to_owned(), true)],
        "the refused recovery replaced nothing"
    );

    // Cancellation first: the recovery waits, then finds its principal gone.
    let third =
        RegistrationRequest { external_id: "app-user-9", identity: "y@example.test", ..NEW_USER };
    let third = registered(&pool, third).await;
    raw_link(&pool, third.user_id, third.identity_id, [3; 32]).await;
    let cancelling =
        sqlx::query("SELECT * FROM cancel_registration($1, $2, 'app-user-9')").bind(ORG).bind(APP);
    let recovered = while_held(&pool, cancelling, complete_raw(&pool, [3; 32], &hash)).await;
    assert_eq!(recovered, "invalid");

    // Recovery first: it refuses the unverified identity, so the cancellation
    // waiting behind it withdraws the registration.
    let fourth =
        RegistrationRequest { external_id: "app-user-10", identity: "z@example.test", ..NEW_USER };
    let fourth = registered(&pool, fourth).await;
    raw_link(&pool, fourth.user_id, fourth.identity_id, [4; 32]).await;
    let cancelled = while_held(
        &pool,
        completing([4; 32], &hash),
        cancel_registration(&pool, scope(0), "app-user-10"),
    )
    .await;
    assert_eq!(cancelled.expect("cancel").user_id, fourth.user_id);

    // Issuing first: the link the recovery presents was revoked behind it.
    let fifth =
        RegistrationRequest { external_id: "app-user-11", identity: "w@example.test", ..NEW_USER };
    let fifth = registered(&pool, fifth).await;
    let verifying = issued(&pool, fifth.user_id).await;
    consume_verification(&pool, scope(0), &verifying).await.expect("verify");
    let stale = link(&pool, "w@example.test").await;
    let issuing = sqlx::query("SELECT * FROM issue_recovery_token($1, $2, 'email', $3, $4, 1800)")
        .bind(ORG)
        .bind(APP)
        .bind("w@example.test")
        .bind(vec![6u8; 32]);
    let recovered = while_held(&pool, issuing, recover(&pool, &stale, NEW_PASSWORD)).await;
    assert_eq!(recovered.expect("recover"), Recover::Invalid);

    // Recovery first: an issue queued behind it finds the new password active.
    let issued = while_held(
        &pool,
        completing([6; 32], &hash),
        issue_recovery(&pool, scope(0), "email", "w@example.test", RecoveryTtl::default()),
    )
    .await;
    assert_matches!(issued, Ok(RecoveryIssue::Issued(_)));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_registration_without_a_password_sets_its_first_through_a_verified_recovery() {
    let (pool, schema) = seeded_database("recoverbare").await;
    let receipt = registered(&pool, BARE_USER).await;
    // Unverified, it is refused like any unverified identity: verify first.
    assert_matches!(
        issue_recovery(&pool, scope(0), "email", ADDRESS, RecoveryTtl::default()).await,
        Ok(RecoveryIssue::Unverified)
    );
    let token = issued(&pool, receipt.user_id).await;
    assert_eq!(
        consume_verification(&pool, scope(0), &token).await.expect("verify"),
        Verify::Verified
    );
    assert_matches!(
        login_as(&pool, NEW_PASSWORD).await,
        Err(Error::Auth(AuthError::IdentityNotFound))
    );

    let issued = link(&pool, ADDRESS).await;
    assert_eq!((issued.user_id, issued.identity_id), (receipt.user_id, receipt.identity_id));
    // The policy still guards the first password, and a refusal uses nothing.
    assert_matches!(
        recover(&pool, &issued, "short").await,
        Err(RecoveryError::InvalidPassword(PasswordRefusal::TooShort))
    );
    assert_eq!(token_state(&pool, issued.token_id).await, "Issued");
    assert_eq!(credentials(&pool, receipt.user_id).await, Vec::<(String, bool)>::new());
    assert_eq!(recover(&pool, &issued, NEW_PASSWORD).await.expect("recover"), Recover::Recovered);
    assert_eq!(token_state(&pool, issued.token_id).await, "Consumed");
    assert_eq!(credentials(&pool, receipt.user_id).await, [("Active".to_owned(), true)]);
    let bound: Option<Uuid> =
        sqlx::query_scalar("SELECT identity_id FROM credentials WHERE user_id = $1")
            .bind(receipt.user_id)
            .fetch_one(&pool)
            .await
            .expect("bound credential");
    assert_eq!(bound, Some(receipt.identity_id));
    let (kind, meta) = events_of(&pool, receipt.user_id).await.pop().expect("events");
    assert_eq!(kind, "RecoveryComplete");
    assert_eq!(meta["revoked_credential_id"], serde_json::Value::Null);
    assert_eq!(meta["token_id"], serde_json::json!(issued.token_id));
    let session = login_as(&pool, NEW_PASSWORD).await.expect("the first password logs in");
    assert_eq!(session.user_id, receipt.user_id);
    assert!(session.identity_verified);
    assert_matches!(
        login_as(&pool, THIRD_PASSWORD).await,
        Err(Error::Auth(AuthError::InvalidCredentials))
    );
    // From here on it is an ordinary principal: the next recovery replaces it.
    let again = link(&pool, ADDRESS).await;
    assert_eq!(recover(&pool, &again, THIRD_PASSWORD).await.expect("again"), Recover::Recovered);
    assert_eq!(
        credentials(&pool, receipt.user_id).await,
        [("Revoked".to_owned(), true), ("Active".to_owned(), true)]
    );
    login_as(&pool, THIRD_PASSWORD).await.expect("the replacement logs in");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_first_password_is_only_for_a_principal_that_never_had_one() {
    let (pool, schema) = seeded_database("recoverfirst").await;
    let receipt = registered(&pool, BARE_USER).await;
    let token = issued(&pool, receipt.user_id).await;
    consume_verification(&pool, scope(0), &token).await.expect("verify");
    let issued = link(&pool, ADDRESS).await;
    // A password credential bound to another identity of the principal, even a
    // revoked one, means this is not a first password: no link, and the link
    // issued before completes nothing.
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO identities (org_id, user_id, kind, value, state)
         VALUES ($1, $2, 'email', 'second@example.test', 'Verified') RETURNING id",
    )
    .bind(ORG)
    .bind(receipt.user_id)
    .fetch_one(&pool)
    .await
    .expect("second identity");
    let hash = hash_password(THIRD_PASSWORD).await.expect("hash");
    sqlx::query(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'password', 'Revoked', $3)",
    )
    .bind(receipt.user_id)
    .bind(other)
    .bind(&hash)
    .execute(&pool)
    .await
    .expect("other credential");
    assert_matches!(
        issue_recovery(&pool, scope(0), "email", ADDRESS, RecoveryTtl::default()).await,
        Ok(RecoveryIssue::NotFound)
    );
    assert_eq!(recover(&pool, &issued, NEW_PASSWORD).await.expect("refused"), Recover::Invalid);
    assert_eq!(token_state(&pool, issued.token_id).await, "Issued");
    assert_eq!(credentials(&pool, receipt.user_id).await, [("Revoked".to_owned(), true)]);
    cleanup(&pool, &schema).await;
}

/// A principal in the seeded namespace with a verified email identity and no
/// credential, made outside registration (as a federated or hand-made one is).
async fn principal_without_password(pool: &PgPool, address: &str) -> Uuid {
    sqlx::query_scalar(
        "WITH member AS (INSERT INTO users DEFAULT VALUES RETURNING id),
              account AS (INSERT INTO accounts (user_id, org_id, state)
                          SELECT id, $1, 'Active' FROM member),
              granted AS (INSERT INTO app_grants (user_id, app_id, state)
                          SELECT id, $2, 'Granted' FROM member)
         INSERT INTO identities (org_id, user_id, kind, value, state)
         SELECT $1, id, 'email', $3, 'Verified' FROM member RETURNING user_id",
    )
    .bind(ORG)
    .bind(APP)
    .bind(address)
    .fetch_one(pool)
    .await
    .expect("principal without a password")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn only_a_passwordless_registrant_gets_a_first_password_by_recovery() {
    let (pool, schema) = seeded_database("recoveronlyregistrants").await;
    // Verified and usable, but no registration made it: no link, as before.
    let outsider = principal_without_password(&pool, "federated@example.test").await;
    assert_matches!(
        issue_recovery(&pool, scope(0), "email", "federated@example.test", RecoveryTtl::default())
            .await,
        Ok(RecoveryIssue::NotFound)
    );
    // A link inserted behind the issuing check completes nothing either.
    let identity: Uuid = sqlx::query_scalar("SELECT id FROM identities WHERE user_id = $1")
        .bind(outsider)
        .fetch_one(&pool)
        .await
        .expect("identity");
    raw_link(&pool, outsider, identity, [7; 32]).await;
    let hash = hash_password(NEW_PASSWORD).await.expect("hash");
    assert_eq!(complete_raw(&pool, [7; 32], &hash).await, "invalid");
    assert_eq!(credentials(&pool, outsider).await, Vec::<(String, bool)>::new());

    // A passwordless registrant is allowed, until its receipt is gone.
    let receipt = registered(&pool, BARE_USER).await;
    let token = issued(&pool, receipt.user_id).await;
    consume_verification(&pool, scope(0), &token).await.expect("verify");
    raw_link(&pool, receipt.user_id, receipt.identity_id, [8; 32]).await;
    let mut tx = pool.begin().await.expect("tx");
    sqlx::query("DELETE FROM registration_bindings WHERE user_id = $1")
        .bind(receipt.user_id)
        .execute(&mut *tx)
        .await
        .expect("drop the receipt");
    let refused: String =
        sqlx::query_scalar("SELECT outcome FROM complete_recovery($1, $2, $3, $4)")
            .bind(ORG)
            .bind(APP)
            .bind(&[8_u8; 32][..])
            .bind(&hash)
            .fetch_one(&mut *tx)
            .await
            .expect("completion without a receipt");
    assert_eq!(refused, "invalid");
    let refused: String = sqlx::query_scalar(
        "SELECT outcome FROM issue_recovery_token($1, $2, 'email', $3, $4, 600)",
    )
    .bind(ORG)
    .bind(APP)
    .bind(ADDRESS)
    .bind(&[9_u8; 32][..])
    .fetch_one(&mut *tx)
    .await
    .expect("issuing without a receipt");
    assert_eq!(refused, "not_found");
    tx.rollback().await.expect("keep the receipt");

    let first = link(&pool, ADDRESS).await;
    assert_eq!(recover(&pool, &first, NEW_PASSWORD).await.expect("first"), Recover::Recovered);
    login_as(&pool, NEW_PASSWORD).await.expect("the first password logs in");
    // From here on recovery is the ordinary replacement.
    let next = link(&pool, ADDRESS).await;
    assert_eq!(recover(&pool, &next, THIRD_PASSWORD).await.expect("next"), Recover::Recovered);
    assert_eq!(
        credentials(&pool, receipt.user_id).await,
        [("Revoked".to_owned(), true), ("Active".to_owned(), true)]
    );
    login_as(&pool, THIRD_PASSWORD).await.expect("the replacement logs in");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_first_password_never_skips_a_session_another_transaction_holds() {
    let (pool, schema) = seeded_database("recoverfirstnowait").await;
    let receipt = registered(&pool, BARE_USER).await;
    let token = issued(&pool, receipt.user_id).await;
    consume_verification(&pool, scope(0), &token).await.expect("verify");
    // No path gives such a principal a session; make one by hand, with a
    // credential that is not a password, to prove none survives.
    let other: Uuid = sqlx::query_scalar(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'federated', 'Active', '') RETURNING id",
    )
    .bind(receipt.user_id)
    .bind(receipt.identity_id)
    .fetch_one(&pool)
    .await
    .expect("non-password credential");
    let session =
        preexisting_bound_session(&pool, receipt.user_id, receipt.identity_id, other).await;
    let issued = link(&pool, ADDRESS).await;
    let mut held = pool.begin().await.expect("held");
    sqlx::query("SELECT 1 FROM sessions WHERE user_id = $1 FOR UPDATE")
        .bind(receipt.user_id)
        .execute(&mut *held)
        .await
        .expect("hold the session");
    let busy = recover(&pool, &issued, NEW_PASSWORD).await.expect_err("refused, not skipped");
    assert_matches!(&busy, RecoveryError::Core(error) if super::account_control::lock_not_available(error));
    assert_eq!(token_state(&pool, issued.token_id).await, "Issued", "the link is unused");
    held.rollback().await.expect("release");
    assert_eq!(recover(&pool, &issued, NEW_PASSWORD).await.expect("retry"), Recover::Recovered);
    let state: String = sqlx::query_scalar("SELECT state FROM sessions WHERE token_digest = $1")
        .bind(&session.digest().as_bytes()[..])
        .fetch_one(&pool)
        .await
        .expect("session");
    assert_eq!(state, "Revoked");
    cleanup(&pool, &schema).await;
}
