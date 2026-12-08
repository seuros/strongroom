use super::*;
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding};
use sqlx::postgres::PgListener;
use strongroom_core::auth::events::{EventCursor, EventLimit, EventPage, FeedError, list_events};
use strongroom_core::auth::replacement::{PasswordReplacement, replace_password};
use strongroom_core::auth::session::SessionScope;
use strongroom_core::auth::verification::consume_verification;

use super::provision::{FIXTURE as IMPORT, import};
use super::registration::{NEW_USER, issued, registered, scope};
use strongroom_core::auth::registration::RegistrationRequest;

const REPLACEMENT: &str = include_str!("../fixtures/replace_password.toml");

async fn page(pool: &PgPool, after: Option<EventCursor>, limit: u16) -> EventPage {
    let limit = EventLimit::new(limit).expect("page size");
    list_events(pool, scope(0), after, limit).await.expect("feed page")
}

/// Reads the feed until it holds `count` events after `after`: a transaction
/// elsewhere on a shared server may hold the snapshot horizon back briefly.
async fn settled(pool: &PgPool, after: Option<EventCursor>, count: usize) -> EventPage {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let page = page(pool, after, 500).await;
        if page.events.len() >= count || Instant::now() > deadline {
            return page;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Reads `scope`'s feed until it shows an event of `kind`, for the same reason.
pub async fn settled_until(pool: &PgPool, scope: SessionScope, kind: &str) -> EventPage {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let page = list_events(pool, scope, None, EventLimit::DEFAULT).await.expect("feed page");
        if page.events.iter().any(|event| event.event_type == kind) || Instant::now() > deadline {
            return page;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn insert_event(executor: impl sqlx::PgExecutor<'_>, kind: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO events (org_id, app_id, actor_type, subject_type, event_type, user_id)
         VALUES ($1, $2, 'system', 'session', $4, $3) RETURNING id",
    )
    .bind(ORG)
    .bind(APP)
    .bind(USER)
    .bind(kind)
    .fetch_one(executor)
    .await
    .expect("feed event")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_feed_carries_one_namespaces_account_events_in_commit_order_without_secrets() {
    let (pool, schema) = seeded_database("feed").await;
    let imported = import(&pool, IMPORT, true).await;
    let upgraded = super::passwords::attempt(&pool, "imported@example.test", "legacy-pässword")
        .await
        .expect("bcrypt login upgrades the hash");
    let replacement = PasswordReplacement::from_toml(REPLACEMENT).expect("replacement");
    replace_password(&pool, &replacement, true).await.expect("replaced");
    let receipt = registered(&pool, NEW_USER).await;
    let token = issued(&pool, receipt.user_id).await;
    consume_verification(&pool, scope(0), &token).await.expect("verified");
    let session = issue(&pool).await;
    assert!(revoke_session(&pool, &session.token).await.expect("logout"));
    // Another namespace's registration stays out of this one's feed.
    sqlx::raw_sql(
        "INSERT INTO orgs (id, name) VALUES ('00000000-0000-7000-8000-000000000011', 'Other');
         INSERT INTO apps (id, org_id, name) VALUES ('00000000-0000-7000-8000-000000000012',
             '00000000-0000-7000-8000-000000000011', 'Other app')",
    )
    .execute(&pool)
    .await
    .expect("second namespace");
    let other = SessionScope {
        org_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0011),
        app_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0012),
        ..scope(0)
    };
    strongroom_core::auth::registration::register(
        &pool,
        other,
        NEW_USER,
        &strongroom_core::config::PasswordPolicy::default(),
    )
    .await
    .expect("same address, other namespace");

    let feed = settled(&pool, None, 7).await;
    let types: Vec<&str> = feed.events.iter().map(|event| event.event_type.as_str()).collect();
    assert_eq!(
        types,
        [
            "Provision",
            "PasswordHashUpgrade",
            "PasswordReplace",
            "Register",
            "VerificationIssue",
            "IdentityVerify",
            "Revoke",
        ],
        "logins' Issue events and the other namespace's stay out"
    );
    let owners: Vec<(Option<Uuid>, Option<Uuid>)> =
        feed.events.iter().map(|event| (event.user_id, event.identity_id)).collect();
    let imported_owner = (Some(imported.user_id), Some(imported.identity_id));
    let registered_owner = (Some(receipt.user_id), Some(receipt.identity_id));
    assert_eq!(
        owners,
        [
            imported_owner,
            imported_owner,
            imported_owner,
            registered_owner,
            registered_owner,
            registered_owner,
            (Some(USER), Some(IDENTITY)),
        ]
    );
    let meta: Vec<serde_json::Value> = feed
        .events
        .iter()
        .map(|event| serde_json::from_str(&event.meta).expect("meta is a JSON object"))
        .collect();
    assert_eq!(meta[0]["credential_id"], imported.credential_id.to_string());
    assert_eq!(meta[1]["credential_id"], imported.credential_id.to_string());
    assert_eq!(meta[2]["revoked_credential_id"], imported.credential_id.to_string());
    assert!(meta[2]["credential_id"].is_string());
    assert!(meta[4]["token_id"].is_string() && meta[4]["expires_at"].is_string());
    assert_eq!(meta[5]["token_id"], meta[4]["token_id"]);
    assert_eq!(meta[6]["session_id"], session.session_id.to_string());
    let text = format!("{:?}", feed.events);
    let wire = token.expose();
    for secret in ["$2a$", "$argon2", &wire[..], &wire[5..], "sr1_", "pässword", "horse"] {
        assert!(!text.contains(secret), "{secret} reached the feed: {text}");
    }
    assert!(upgraded.identity_verified);

    // Pages follow each other exactly, and an exhausted feed keeps its cursor.
    let first = page(&pool, None, 3).await;
    let second = page(&pool, first.next, 3).await;
    let third = page(&pool, second.next, 3).await;
    let paged: Vec<Uuid> = [&first, &second, &third]
        .iter()
        .flat_map(|page| page.events.iter().map(|event| event.id))
        .collect();
    let all: Vec<Uuid> = feed.events.iter().map(|event| event.id).collect();
    assert_eq!(paged, all);
    assert_eq!(third.next, feed.next);
    let drained = page(&pool, feed.next, 3).await;
    let oldest = Some(feed.events[0].at);
    assert_eq!(drained, EventPage { events: Vec::new(), next: None, oldest_at: oldest });
    assert_eq!(feed.oldest_at, oldest, "the first stored event is where pruning starts");
    cleanup(&pool, &schema).await;
}

/// A cursor this build would issue for transaction `xact`.
fn cursor_at(xact: u64) -> EventCursor {
    let mut bytes = [0u8; 25];
    bytes[0] = 1;
    bytes[1..9].copy_from_slice(&xact.to_be_bytes());
    Base64UrlUnpadded::encode_string(&bytes).parse().expect("cursor")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_cursor_from_ahead_of_the_database_is_refused_not_waited_on() {
    let (pool, schema) = seeded_database("feedahead").await;
    let registered = registered(&pool, NEW_USER).await;
    let feed = settled(&pool, None, 1).await;
    assert_eq!(feed.events[0].user_id, Some(registered.user_id));
    // The cursor a consumer holds after a restore to before it was issued, or a
    // failover to a server that never reached it.
    let next: u64 = sqlx::query_scalar::<_, String>("SELECT pg_current_xact_id()::text")
        .fetch_one(&pool)
        .await
        .expect("current transaction")
        .parse()
        .expect("xid8");
    let limit = EventLimit::DEFAULT;
    for ahead in [next + 1, next + 1_000_000, u64::MAX] {
        assert_matches!(
            list_events(&pool, scope(0), Some(cursor_at(ahead)), limit).await,
            Err(FeedError::CursorAhead),
            "{ahead}"
        );
    }
    // A cursor this database could have issued still pages normally.
    for cursor in [feed.next, Some(cursor_at(0)), Some(cursor_at(next - 1))] {
        assert!(list_events(&pool, scope(0), cursor, limit).await.is_ok(), "{cursor:?}");
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn an_event_that_commits_after_a_later_one_is_never_skipped() {
    let (pool, schema) = seeded_database("feedorder").await;
    let start = settled(&pool, None, 0).await.next;
    // The earlier transaction writes its event first, then stays open.
    let mut earlier = pool.begin().await.expect("earlier transaction");
    let first = insert_event(&mut *earlier, "Revoke").await;
    let mut later = pool.begin().await.expect("later transaction");
    // A type the feed has never named is an account event all the same; only
    // the per-request session noise stays out.
    let second = insert_event(&mut *later, "SomeFutureAccountEvent").await;
    later.commit().await.expect("the later transaction commits first");
    for noise in ["Issue", "Rotate"] {
        insert_event(&mut *earlier, noise).await;
    }
    assert!(first < second, "time-ordered IDs put the uncommitted event first");

    // A reader ordering by ID alone would hand out `second` now and move its
    // cursor past `first`, which then commits behind it and is never read.
    let naive: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM events WHERE id >= $1 ORDER BY id")
        .bind(first)
        .fetch_all(&pool)
        .await
        .expect("naive read");
    assert_eq!(naive, [second]);
    let held = page(&pool, start, 500).await;
    assert!(held.events.is_empty(), "nothing past an open transaction: {held:?}");
    assert_eq!(held.next, None);

    earlier.commit().await.expect("the earlier transaction commits last");
    let settled = settled(&pool, start, 2).await;
    let ids: Vec<Uuid> = settled.events.iter().map(|event| event.id).collect();
    assert_eq!(ids, [first, second], "ordered by transaction, nothing skipped");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn feed_events_notify_opted_in_apps_with_the_app_id_only() {
    let (pool, schema) = seeded_database("feednotify").await;
    let mut listener = PgListener::connect_with(&pool).await.expect("listener");
    listener.listen("strongroom_events").await.expect("LISTEN");
    let quiet = async |listener: &mut PgListener, what: &str| {
        let heard = tokio::time::timeout(Duration::from_millis(300), listener.recv()).await;
        assert!(heard.is_err(), "{what} notified: {heard:?}");
    };
    // Not opted in: a feed event is written, nobody is woken.
    registered(&pool, NEW_USER).await;
    quiet(&mut listener, "an app that did not opt in").await;

    let url = std::env::var("STRONGROOM_TEST_DATABASE_URL").expect("database URL");
    let mut config = DatabaseConfig::new(url, schema.clone(), 2);
    config.notify_apps = Box::new([APP]);
    let notifying = pool::connect(&config).await.expect("opted-in pool");
    // A login issues a session, which is not a feed event: no wake-up.
    issue(&notifying).await;
    quiet(&mut listener, "a session issue").await;
    let other =
        RegistrationRequest { external_id: "app-user-8", identity: "x@example.test", ..NEW_USER };
    registered(&notifying, other).await;
    let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .expect("a notification")
        .expect("listener connection");
    assert_eq!(notification.channel(), "strongroom_events");
    assert_eq!(notification.payload(), APP.to_string());
    let cancelled = strongroom_core::auth::registration::cancel_registration(
        &notifying,
        scope(0),
        "app-user-8",
    )
    .await
    .expect("cancel");
    let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .expect("a cancel notification")
        .expect("listener connection");
    assert_eq!(notification.payload(), APP.to_string());
    // Migration 011 recreated the trigger: its events notify too.
    strongroom_core::auth::recovery::issue_recovery(
        &notifying,
        scope(0),
        "email",
        "user@example.com",
        strongroom_core::config::RecoveryTtl::default(),
    )
    .await
    .expect("recovery link");
    let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .expect("a recovery notification")
        .expect("listener connection");
    assert_eq!(notification.payload(), APP.to_string());
    let feed = settled(&pool, None, 4).await;
    let kinds: Vec<(&str, Option<Uuid>)> =
        feed.events.iter().map(|event| (event.event_type.as_str(), event.user_id)).collect();
    assert_eq!(
        kinds[kinds.len() - 2..],
        [("RegistrationCancel", Some(cancelled.user_id)), ("RecoveryIssue", Some(USER))]
    );
    notifying.close().await;
    drop(listener);
    cleanup(&pool, &schema).await;
}
