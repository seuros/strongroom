//! The `strongroom` SDK against a real service listener: its typed client over
//! plain HTTP, and its OAuth adapter driving the delegation routes, through a
//! disposable PostgreSQL 18 schema.

use super::*;
use serde_json::json;
use strongroom::client::{
    Disconnect, ExchangeRequest, Introspection, PageRequest, PersonalTokenRequest, Registration,
    Resources, ServiceClient, ServiceError, ServiceKey, operation_id,
};
use strongroom::login::OidcStepUp;
use strongroom::oauth::authorize::{self, Decision};
use strongroom::oauth::transaction::{
    self, AuthorizationTransaction, MemoryTransactionStore, TransactionStore,
};
use strongroom::oauth::{OAuthConfig, bearer, registration, revocation, token};
use strongroom::public::{
    DeviceDeclaration, DeviceKind, IdentityKind, Login, PublicClient, PublicError,
};

use super::delegation::{
    CHALLENGE, REDIRECT, RESOURCE, VERIFIER, delegating, delegating_with_mfa, session_token,
};
use super::postgres::{Apps, apps, drop_schema, prepared};
use crate::Scope;

const USER: &str = "00000000-0000-7000-8000-000000000003";

/// A real service listener on a loopback port, stopped when dropped.
struct Listener {
    base: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _already_stopped = stop.send(());
        }
    }
}

async fn listen(state: ServiceState, config: &Config) -> Listener {
    let listener =
        crate::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let scope = Scope::new().with_signal(async move {
        let _stopped_or_dropped = stopped.await;
    });
    let limits = crate::Limits::public(&config.server);
    tokio::spawn(async move {
        serve(listener, state, limits, scope.clone_weak()).await.expect("service listener");
    });
    Listener { base: format!("http://{addr}"), stop: Some(stop) }
}

fn sdk(listener: &Listener) -> ServiceClient {
    ServiceClient::new(&listener.base, "users", ServiceKey::new(KEY).expect("key")).expect("client")
}

fn oauth() -> OAuthConfig {
    OAuthConfig::new("https://rog.usaid.com", [RESOURCE.to_owned()], ["read".to_owned()])
        .expect("oauth")
}

fn user() -> Uuid {
    Uuid::try_parse(USER).expect("user")
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_drives_a_whole_connection_over_http() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { public, .. } = apps(&pool, &config);
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let listener = listen(state, &config).await;
    let client = sdk(&listener);
    let oauth = oauth();
    let session = session_token(&public).await;

    let (client_id, consumed) = consented(&client, &oauth).await;
    let location =
        transaction::approve(&client, &oauth, &consumed, &session, None).await.expect("approved");
    let code = location
        .split(['?', '&'])
        .find_map(|pair| pair.strip_prefix("code="))
        .expect("code")
        .to_owned();
    assert!(location.contains("state=s1") && location.contains("iss=https%3A%2F%2Frog.usaid.com"));

    // The token endpoint through the adapter.
    let answered = token::token(
        &client,
        format!("grant_type=authorization_code&client_id={client_id}&code={code}&code_verifier={VERIFIER}")
            .as_bytes(),
    )
    .await;
    assert_eq!(answered.status, 200, "{}", answered.body);
    let tokens: serde_json::Value = serde_json::from_str(&answered.body).expect("json");
    let access = tokens["access_token"].as_str().expect("access").to_owned();
    let refresh = tokens["refresh_token"].as_str().expect("refresh").to_owned();
    let replay = token::token(
        &client,
        format!("grant_type=authorization_code&client_id={client_id}&code={code}&code_verifier={VERIFIER}")
            .as_bytes(),
    )
    .await;
    assert_eq!((replay.status, replay.body.as_str()), (400, r#"{"error":"invalid_grant"}"#));

    // The replay ended the grant; connect again with the typed client directly.
    let again =
        transaction::approve(&client, &oauth, &consumed, &session, None).await.expect("again");
    let code = again.split(['?', '&']).find_map(|pair| pair.strip_prefix("code=")).expect("code");
    let decoded: String = url::form_urlencoded::parse(format!("c={code}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .expect("code");
    let grant = client
        .exchange(&ExchangeRequest {
            client_id: &client_id,
            code: &decoded,
            code_verifier: VERIFIER,
            redirect_uri: Some(REDIRECT),
            resource: Resources(&[RESOURCE]),
        })
        .await
        .expect("exchange");
    assert_eq!(grant.scope, "read");
    assert!(!format!("{grant:?}").contains(grant.access_token.expose()));
    let protected = bearer::protect(
        &client,
        RESOURCE,
        &[&format!("Bearer {}", grant.access_token.expose())],
        Some("read"),
    )
    .await
    .expect("live");
    assert_eq!(protected.user_id(), user());
    assert_eq!(
        client.introspect(&access, RESOURCE).await.expect("introspect"),
        Introspection::Inactive,
        "the replayed code's grant is revoked"
    );
    let ended = token::token(
        &client,
        format!("grant_type=refresh_token&client_id={client_id}&refresh_token={refresh}")
            .as_bytes(),
    )
    .await;
    assert_eq!(ended.status, 400);
    let page =
        client.grants(user(), PageRequest { limit: Some(1), cursor: None }).await.expect("grants");
    assert_eq!((page.grants.len(), page.next_cursor), (1, None));
    let revoked = client
        .disconnect(&Disconnect {
            operation_id: operation_id().expect("op"),
            user_id: user(),
            client_id: Uuid::try_parse(&client_id).expect("uuid"),
        })
        .await
        .expect("disconnect");
    assert_eq!(revoked, 1);
    assert_eq!(
        client.introspect(grant.access_token.expose(), RESOURCE).await.expect("introspect"),
        Introspection::Inactive
    );
    drop(listener);
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_covers_personal_tokens_and_the_account_routes() {
    let mut config = delegating("max_personal_tokens = 1\n");
    let pool = prepared(&mut config).await;
    let Apps { public, .. } = apps(&pool, &config);
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let listener = listen(state, &config).await;
    let client = sdk(&listener);
    let session = session_token(&public).await;

    let request = PersonalTokenRequest {
        session_token: &session,
        name: "Claude Code",
        resource: Resources(&[RESOURCE]),
        scope: "read",
    };
    let issued = client.create_personal_token(&request).await.expect("create");
    assert_eq!(issued.token.prefix(), "srp1");
    assert_eq!(client.create_personal_token(&request).await, Err(ServiceError::PersonalTokenLimit));
    let listed = client.personal_tokens(user(), PageRequest::default()).await.expect("list");
    assert_eq!(listed.personal_tokens[0].token_id, issued.token_id);
    client.renew_personal_token(&session, issued.token_id).await.expect("renew");
    let rotated = client.rotate_personal_token(&session, issued.token_id).await.expect("rotate");
    assert_ne!(rotated.token_id, issued.token_id);
    assert_eq!(
        client.introspect(issued.token.expose(), RESOURCE).await.expect("old"),
        Introspection::Inactive
    );
    assert!(matches!(
        client.introspect(rotated.token.expose(), RESOURCE).await.expect("new"),
        Introspection::Active(_)
    ));
    assert_eq!(
        client.renew_personal_token(&session, issued.token_id).await,
        Err(ServiceError::NotFound)
    );
    client.revoke_personal_token(&session, rotated.token_id).await.expect("revoke");
    client.revoke_personal_token(&session, rotated.token_id).await.expect("idempotent");
    assert_eq!(
        client
            .create_personal_token(&PersonalTokenRequest { session_token: "sr1_nope", ..request })
            .await,
        Err(ServiceError::InvalidSession)
    );

    // The account routes, and the feed that saw all of it.
    let registered = client
        .register(&Registration {
            external_id: "sdk-1",
            identity_kind: "email",
            identity: "sdk@example.test",
            password: Some("correct horse battery"),
        })
        .await
        .expect("register");
    assert!(registered.created);
    let passwordless = Registration {
        external_id: "sdk-2",
        identity_kind: "email",
        identity: "bare-sdk@example.test",
        password: None,
    };
    let bare = client.register(&passwordless).await.expect("register without a password");
    assert!(bare.created);
    assert!(!client.register(&passwordless).await.expect("replay").created);
    let link = client.issue_verification(registered.user_id).await.expect("link");
    assert_eq!(link.token.prefix(), "srv1");
    assert_eq!(
        client.issue_recovery("email", "nobody@example.test").await,
        Err(ServiceError::NotFound)
    );
    let suspended = client.suspend(user()).await.expect("suspend");
    assert!(suspended.changed);
    assert!(client.reinstate(user()).await.expect("reinstate").changed);
    assert_eq!(client.revoke_sessions(user()).await.expect("sign out"), 0);
    let page = client.events(None, Some(500)).await.expect("feed");
    let types: Vec<&str> = page.events.iter().map(|event| event.event_type.as_str()).collect();
    for expected in [
        "PersonalTokenIssue",
        "PersonalTokenRotate",
        "PersonalTokenRevoke",
        "Register",
        "AccountSuspend",
    ] {
        assert!(types.contains(&expected), "{expected} in {types:?}");
    }
    // A wrong key is refused before any work.
    let wrong = ServiceClient::new(
        &listener.base,
        "users",
        ServiceKey::new("srk1__-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").expect("key"),
    )
    .expect("client");
    assert_eq!(wrong.suspend(user()).await, Err(ServiceError::Unauthorized));
    drop(listener);
    drop_schema(pool, &config).await;
}

/// A fresh connection of the seeded member to a client of its own: the
/// client's ID, the access token and the refresh token.
async fn connected(
    client: &ServiceClient,
    oauth: &OAuthConfig,
    session: &str,
) -> (String, String, String) {
    let (client_id, consumed) = consented(client, oauth).await;
    let location =
        transaction::approve(client, oauth, &consumed, session, None).await.expect("approved");
    let code =
        location.split(['?', '&']).find_map(|pair| pair.strip_prefix("code=")).expect("code");
    let answered = token::token(
        client,
        format!("grant_type=authorization_code&client_id={client_id}&code={code}&code_verifier={VERIFIER}")
            .as_bytes(),
    )
    .await;
    assert_eq!(answered.status, 200, "{}", answered.body);
    let tokens: serde_json::Value = serde_json::from_str(&answered.body).expect("json");
    let secret = |name: &str| tokens[name].as_str().expect("token").to_owned();
    (client_id, secret("access_token"), secret("refresh_token"))
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_a_client_revokes_its_own_grant_and_nobody_elses() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { public, .. } = apps(&pool, &config);
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let listener = listen(state, &config).await;
    let client = sdk(&listener);
    let oauth = oauth();
    let session = session_token(&public).await;
    let (first, first_access, first_refresh) = connected(&client, &oauth, &session).await;
    let (second, second_access, second_refresh) = connected(&client, &oauth, &session).await;
    let revoke = |client_id: &str, token: &str| {
        let body = format!("client_id={client_id}&token={token}&token_type_hint=refresh_token");
        let client = &client;
        async move { revocation::revoke(client, body.as_bytes()).await }
    };
    let live = |token: String| {
        let client = &client;
        async move {
            client.introspect(&token, RESOURCE).await.expect("introspect")
                != Introspection::Inactive
        }
    };

    // Nothing to revoke: every one of these is answered like a success, and
    // ends nothing.
    for (client_id, token) in [
        (second.as_str(), first_refresh.as_str()),
        (second.as_str(), first_access.as_str()),
        (first.as_str(), "srf1_not-a-token"),
        (first.as_str(), session.as_str()),
        ("00000000-0000-7000-8000-00000000dead", first_refresh.as_str()),
        ("not a client", first_refresh.as_str()),
    ] {
        let answered = revoke(client_id, token).await;
        assert_eq!((answered.status, answered.body.as_str()), (200, ""), "{client_id}");
    }
    assert!(live(first_access.clone()).await && live(second_access.clone()).await);
    // A malformed request is still a malformed request.
    assert_eq!(revocation::revoke(&client, b"client_id=x").await.status, 400);
    let secret = format!("client_id={first}&token={first_refresh}&client_secret=s");
    assert_eq!(revocation::revoke(&client, secret.as_bytes()).await.status, 401);
    assert!(live(first_access.clone()).await);

    // The refresh token ends the grant: the access token dies with it.
    let ended = revoke(&first, &first_refresh).await;
    assert_eq!((ended.status, ended.body.as_str()), (200, ""));
    assert!(!live(first_access.clone()).await);
    let refreshed = token::token(
        &client,
        format!("grant_type=refresh_token&client_id={first}&refresh_token={first_refresh}")
            .as_bytes(),
    )
    .await;
    assert_eq!((refreshed.status, refreshed.body.as_str()), (400, r#"{"error":"invalid_grant"}"#));
    // Again is the same answer, and the typed client says nothing ended.
    assert_eq!(revoke(&first, &first_refresh).await.status, 200);
    assert_eq!(client.revoke_token(&first, &first_refresh).await, Ok(false));
    assert!(live(second_access.clone()).await, "the other client's grant is untouched");

    // The access token ends it just as well.
    assert_eq!(client.revoke_token(&second, &second_access).await, Ok(true));
    assert!(!live(second_access).await);
    let refreshed = token::token(
        &client,
        format!("grant_type=refresh_token&client_id={second}&refresh_token={second_refresh}")
            .as_bytes(),
    )
    .await;
    assert_eq!(refreshed.status, 400);

    // One event per grant, attributed to the client that asked.
    let events: Vec<(String, Option<Uuid>)> = sqlx::query_as(
        "SELECT actor_type, actor_id FROM events
         WHERE event_type = 'DelegationRevoke' AND meta->>'reason' = 'client' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("events");
    let actor = |id: &str| ("client".to_owned(), Some(Uuid::try_parse(id).expect("uuid")));
    assert_eq!(events, [actor(&first), actor(&second)]);
    // The member's page no longer lists either.
    let page =
        client.grants(user(), PageRequest { limit: None, cursor: None }).await.expect("grants");
    assert_eq!(page.grants.len(), 0);
    drop(listener);
    drop_schema(pool, &config).await;
}

/// A real public listener on a loopback port, stopped when dropped.
async fn listen_public(pool: &sqlx::PgPool, config: &Config) -> Listener {
    let state = crate::public::PublicState::new(pool.clone(), config).expect("public state");
    let listener =
        crate::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let scope = Scope::new().with_signal(async move {
        let _stopped_or_dropped = stopped.await;
    });
    let limits = crate::Limits::public(&config.server);
    tokio::spawn(async move {
        crate::public::serve(listener, state, limits, scope.clone_weak())
            .await
            .expect("public listener");
    });
    Listener { base: format!("http://{addr}"), stop: Some(stop) }
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_public_client_holds_a_session_through_a_password_change() {
    const NEW: &str = "a brand new passphrase";
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let listener = listen_public(&pool, &config).await;
    let client = PublicClient::new(&listener.base, "users").expect("client");
    let login = |password: &'static str| {
        client.login(IdentityKind::Email, "same@example.test", password, None)
    };

    assert_eq!(login("not the password").await.err(), Some(PublicError::InvalidCredentials));
    let Ok(Login::Session { token, issued }) = login("seeded-password").await else {
        panic!("a session")
    };
    let seen = client.me(&token).await.expect("me");
    assert_eq!((seen.session_id, seen.user_id), (issued.session_id, issued.user_id));

    // Rotation: a new token for the same member, and the old one is dead.
    let rotated = client.rotate(&token, None).await.expect("rotated");
    assert_eq!(rotated.session.user_id, issued.user_id);
    assert_ne!(rotated.token, token);
    assert_eq!(client.me(&token).await.err(), Some(PublicError::InvalidSession));
    let token = rotated.token;

    // A second session elsewhere, to see the change end it.
    let Ok(Login::Session { token: elsewhere, .. }) = login("seeded-password").await else {
        panic!("a second session")
    };

    // Refusals change nothing: the session keeps working.
    let wrong = client.change_password(&token, "not the password", NEW, None).await;
    assert_eq!(wrong.err(), Some(PublicError::InvalidCredentials));
    let weak = client.change_password(&token, "seeded-password", "short", None).await;
    assert!(matches!(weak, Err(PublicError::InvalidPassword { .. })), "{weak:?}");
    client.me(&token).await.expect("still live");

    let changed =
        client.change_password(&token, "seeded-password", NEW, None).await.expect("changed");
    assert_eq!(changed.session.user_id, issued.user_id);
    assert_eq!(client.me(&token).await.err(), Some(PublicError::InvalidSession));
    assert_eq!(client.me(&elsewhere).await.err(), Some(PublicError::InvalidSession));
    client.me(&changed.token).await.expect("the rotated session is live");
    assert_eq!(login("seeded-password").await.err(), Some(PublicError::InvalidCredentials));
    assert!(matches!(login(NEW).await, Ok(Login::Session { .. })));

    client.logout(&changed.token).await.expect("logout");
    assert_eq!(client.me(&changed.token).await.err(), Some(PublicError::InvalidSession));
    drop(listener);
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_lists_a_members_sessions_and_ends_one_of_them() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let service = listen(state, &config).await;
    let public = listen_public(&pool, &config).await;
    let client = sdk(&service);
    let members = PublicClient::new(&public.base, "users").expect("client");
    let login = || async {
        match members.login(IdentityKind::Email, "same@example.test", "seeded-password", None).await
        {
            Ok(Login::Session { token, issued }) => (token, issued.session_id),
            other => panic!("a session: {other:?}"),
        }
    };
    assert_eq!(client.sessions(user()).await.expect("none yet"), []);
    let (laptop, laptop_session) = login().await;
    let (phone, phone_session) = login().await;

    // Newest sign-in first, each named as `/me` names it.
    let listed = client.sessions(user()).await.expect("sessions");
    let ids: Vec<Uuid> = listed.iter().map(|live| live.session_id).collect();
    assert_eq!(ids, [phone_session, laptop_session]);
    assert!(
        listed.iter().all(|live| live.amr == ["pwd"] && live.rotated_at.is_none()),
        "{listed:?}"
    );
    assert_ne!(listed[0].family_id, listed[1].family_id);
    let laptop_family = listed[1].family_id;

    // A rotation is the same sign-in under a new row.
    let laptop = members.rotate(&laptop, None).await.expect("rotated");
    let listed = client.sessions(user()).await.expect("sessions");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[1].family_id, laptop_family);
    assert_eq!(listed[1].session_id, laptop.session.session_id);
    assert!(listed[1].rotated_at.is_some_and(|at| at > listed[1].signed_in_at));
    assert!(listed[0].rotated_at.is_none());

    // Nothing to end: a family that is not the member's, and a member that
    // is not the namespace's.
    assert_eq!(client.revoke_session(user(), Uuid::from_u128(0xdead)).await, Ok(false));
    let stranger = Uuid::from_u128(0xbeef);
    assert_eq!(client.sessions(stranger).await, Err(ServiceError::NotFound));
    assert_eq!(client.revoke_session(stranger, laptop_family).await, Err(ServiceError::NotFound));
    members.me(&laptop.token).await.expect("still signed in");

    // Sign the laptop out: its whole family, and only it.
    assert_eq!(client.revoke_session(user(), laptop_family).await, Ok(true));
    assert_eq!(members.me(&laptop.token).await.err(), Some(PublicError::InvalidSession));
    members.me(&phone).await.expect("the phone is untouched");
    let listed = client.sessions(user()).await.expect("sessions");
    assert_eq!(listed.iter().map(|live| live.session_id).collect::<Vec<_>>(), [phone_session]);
    assert_eq!(client.revoke_session(user(), laptop_family).await, Ok(false));

    // A member's own logout takes its session off the list too.
    members.logout(&phone).await.expect("logout");
    assert_eq!(client.sessions(user()).await.expect("sessions"), []);
    drop((service, public));
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_closing_an_account_ends_everything_and_keeps_its_name_taken() {
    let mut config = delegating("");
    let pool = prepared(&mut config).await;
    let Apps { public: app, .. } = apps(&pool, &config);
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let service = listen(state, &config).await;
    let public = listen_public(&pool, &config).await;
    let client = sdk(&service);
    let members = PublicClient::new(&public.base, "users").expect("client");
    let login = || members.login(IdentityKind::Email, "same@example.test", "seeded-password", None);
    let Ok(Login::Session { token, .. }) = login().await else { panic!("a session") };
    // A connected app and a personal token, to see them end too.
    let session = session_token(&app).await;
    let (_, access, refresh) = connected(&client, &oauth(), &session).await;
    let personal = client
        .create_personal_token(&PersonalTokenRequest {
            session_token: &session,
            name: "laptop",
            resource: Resources(&[RESOURCE]),
            scope: "read",
        })
        .await
        .expect("personal token");
    let live = |token: String| {
        let client = &client;
        async move {
            client.introspect(&token, RESOURCE).await.expect("introspect")
                != Introspection::Inactive
        }
    };
    assert!(live(access.clone()).await && live(personal.token.expose().to_owned()).await);

    assert_eq!(client.close_account(Uuid::from_u128(0xbeef)).await, Err(ServiceError::NotFound));
    let closed = client.close_account(user()).await.expect("closed");
    assert!(closed.changed && closed.revoked_sessions >= 2, "{closed:?}");

    // Nothing of the member works any more.
    assert_eq!(members.me(&token).await.err(), Some(PublicError::InvalidSession));
    assert_eq!(login().await.err(), Some(PublicError::InvalidCredentials));
    assert!(!live(access).await && !live(personal.token.expose().to_owned()).await);
    let refreshed = token::token(
        &client,
        format!("grant_type=refresh_token&client_id=x&refresh_token={refresh}").as_bytes(),
    )
    .await;
    assert_ne!(refreshed.status, 200);
    assert_eq!(client.sessions(user()).await.expect("sessions"), []);

    // It is final, and saying it twice changes nothing.
    let again = client.close_account(user()).await.expect("again");
    assert_eq!((again.changed, again.revoked_sessions), (false, 0));
    assert!(
        matches!(client.reinstate(user()).await, Err(ServiceError::Conflict(code)) if code == "account_disabled")
    );
    let recovery = client.issue_recovery("email", "same@example.test").await;
    assert!(recovery.is_err(), "no way back in by mail: {recovery:?}");

    // The address stays taken: nobody else can become this member.
    let taken = client
        .register(&Registration {
            external_id: "someone-else",
            identity_kind: "email",
            identity: "same@example.test",
            password: Some("a perfectly fine passphrase"),
        })
        .await;
    assert!(matches!(&taken, Err(ServiceError::Conflict(_))), "{taken:?}");

    let events: Vec<String> = sqlx::query_scalar(
        "SELECT event_type FROM events WHERE user_id = $1
           AND event_type IN ('AccountClose', 'DelegationRevoke', 'PersonalTokenRevoke')
         ORDER BY event_type",
    )
    .bind(user())
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(events, ["AccountClose", "DelegationRevoke", "PersonalTokenRevoke"]);
    drop((service, public));
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_a_member_renames_and_keeps_both_their_session_and_their_old_name() {
    const PASSWORD: &str = "correct horse battery";
    let accounts =
        ACCOUNTS.replace("register = true", "register = true\nregister_kinds = [\"username\"]");
    let mut config: Config = format!("{BASE}\n{accounts}").parse().expect("username namespace");
    let pool = prepared(&mut config).await;
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let service = listen(state, &config).await;
    let public = listen_public(&pool, &config).await;
    let client = sdk(&service);
    let members = PublicClient::new(&public.base, "users").expect("client");
    let register = |external_id: &'static str, identity: &'static str| {
        let client = &client;
        async move {
            client
                .register(&Registration {
                    external_id,
                    identity_kind: "username",
                    identity,
                    password: Some(PASSWORD),
                })
                .await
        }
    };
    let login = |name: &'static str| members.login(IdentityKind::Username, name, PASSWORD, None);
    let ada = register("app-ada", "ada").await.expect("ada");
    let bob = register("app-bob", "bob").await.expect("bob");
    let Ok(Login::Session { token, .. }) = login("ada").await else { panic!("a session") };

    // Refusals change nothing.
    let rename = |user, name: &'static str| {
        let client = &client;
        async move { client.change_username(user, name).await }
    };
    let conflict = |code: &str| Err(ServiceError::Conflict(code.to_owned()));
    assert_eq!(rename(ada.user_id, "bob").await, conflict("identity_taken"));
    assert!(matches!(
        rename(ada.user_id, "Ada Lovelace").await,
        Err(ServiceError::InvalidRequest { .. })
    ));
    assert_eq!(rename(Uuid::from_u128(0xbeef), "carol").await, Err(ServiceError::NotFound));
    // The seeded member has an address and no username.
    assert_eq!(rename(user(), "carol").await, conflict("no_username"));
    let same = rename(ada.user_id, "ada").await.expect("unchanged");
    assert_eq!((same.identity_id, same.changed), (ada.identity_id, false));

    // The same identity under a new name: the session never notices.
    let renamed = rename(ada.user_id, "countess").await.expect("renamed");
    assert_eq!((renamed.identity_id, renamed.changed), (ada.identity_id, true));
    assert_eq!(members.me(&token).await.expect("still signed in").user_id, ada.user_id);
    assert!(matches!(login("countess").await, Ok(Login::Session { .. })));
    assert_eq!(login("ada").await.err(), Some(PublicError::InvalidCredentials));

    // The old name is hers, not free: nobody registers it or renames into it.
    let squatter = register("app-eve", "ada").await;
    assert!(matches!(&squatter, Err(ServiceError::Conflict(_))), "{squatter:?}");
    assert_eq!(rename(bob.user_id, "ada").await, conflict("identity_taken"));
    assert_eq!(rename(bob.user_id, "countess").await, conflict("identity_taken"));

    // She can take it back, and then the other name is the reserved one.
    let back = rename(ada.user_id, "ada").await.expect("back");
    assert_eq!((back.identity_id, back.changed), (ada.identity_id, true));
    assert!(matches!(login("ada").await, Ok(Login::Session { .. })));
    assert_eq!(login("countess").await.err(), Some(PublicError::InvalidCredentials));
    assert_eq!(rename(bob.user_id, "countess").await, conflict("identity_taken"));
    members.me(&token).await.expect("the first session is still live");

    // One live name and one reservation, and events that carry no name.
    let names: Vec<(String, String)> =
        sqlx::query_as("SELECT value, state FROM identities WHERE user_id = $1 ORDER BY value")
            .bind(ada.user_id)
            .fetch_all(&pool)
            .await
            .expect("identities");
    let row = |value: &str, state: &str| (value.to_owned(), state.to_owned());
    assert_eq!(names, [row("ada", "Verified"), row("countess", "Disabled")]);
    let events: Vec<String> = sqlx::query_scalar(
        "SELECT meta::text FROM events WHERE event_type = 'IdentityChange' AND user_id = $1",
    )
    .bind(ada.user_id)
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(events, [r#"{"kind": "username"}"#, r#"{"kind": "username"}"#]);

    // A suspended member's name stays as it is.
    client.suspend(bob.user_id).await.expect("suspended");
    assert_eq!(rename(bob.user_id, "robert").await, conflict("account_inactive"));
    drop((service, public));
    drop_schema(pool, &config).await;
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_declares_devices_ties_a_grant_to_one_and_revokes_it() {
    // The namespace accepts one attested authenticator model.
    let model = Uuid::from_u128(0x2fc0_579f);
    let mut config = delegating(&format!(
        "{WEBAUTHN}[[accounts.users.webauthn.authenticators]]\nname = \"Test key\"\naaguid = \"{model}\"\n\
         ca_pem = '''\n{}'''\n",
        include_str!("../../../../strongroom-core/tests/fixtures/attestation_root.pem")
    ));
    let pool = prepared(&mut config).await;
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let service = listen(state, &config).await;
    let public = listen_public(&pool, &config).await;
    let client = sdk(&service);
    let oauth = oauth();
    let members = PublicClient::new(&public.base, "users").expect("client");
    let members = &members;
    let login = |id: &'static str, label: &'static str, kind| async move {
        let device = Some(DeviceDeclaration { id, label, kind });
        let login = members
            .login_on(IdentityKind::Email, "same@example.test", "seeded-password", device, None)
            .await;
        match login {
            Ok(Login::Session { token, issued }) => (token, issued.device_id.expect("linked")),
            other => panic!("a session: {other:?}"),
        }
    };
    let (laptop, laptop_device) = login("l1", "Work laptop", DeviceKind::Browser).await;
    let (phone, phone_device) = login("p1", "Pixel 9", DeviceKind::Native).await;

    // The device follows the session through `/me` and a rotation.
    assert_eq!(members.me(&phone).await.expect("me").device_id, Some(phone_device));
    let phone = members.rotate(&phone, None).await.expect("rotated");
    assert_eq!(phone.session.device_id, Some(phone_device));

    // A hardware key is listed with the member's passkeys, not their devices.
    assert_eq!(client.passkeys(user()).await, Ok(Vec::new()));
    // Before the member holds a factor the password is proof enough.
    // A namespace that lists models asks every registration for its attestation.
    let proof = OidcStepUp { password: Some("seeded-password"), ..OidcStepUp::default() };
    let begun = members.begin_passkey_registration(&laptop, &proof, None).await.expect("options");
    assert_eq!(begun.options["publicKey"]["attestation"], "direct");
    add_security_key(&pool, model).await;
    let keys = client.passkeys(user()).await.expect("passkeys");
    let [key] = keys.as_slice() else { panic!("one key: {keys:?}") };
    assert_eq!(
        (key.label.as_str(), key.second_factor_only, key.backed_up),
        ("YubiKey", true, false)
    );
    assert_eq!(key.last_used_at, None);
    assert_eq!((key.aaguid, key.model.as_deref()), (Some(model), Some("Test key")));

    assert_eq!(client.rename_device(user(), phone_device, "My phone").await, Ok(true));
    let listed = client.devices(user()).await.expect("devices");
    let seen: Vec<_> = listed
        .iter()
        .map(|d| (d.device_id, d.label.as_str(), d.kind.as_str(), d.sessions))
        .collect();
    assert_eq!(
        seen,
        [(phone_device, "My phone", "native", 1), (laptop_device, "Work laptop", "browser", 1)]
    );

    // The consent names the phone: its grant says so and ends with it.
    let (client_id, consumed) = consented(&client, &oauth).await;
    let location =
        transaction::approve(&client, &oauth, &consumed, laptop.expose(), Some(phone_device))
            .await
            .expect("approved");
    let code = url::Url::parse(&location)
        .expect("location")
        .query_pairs()
        .find_map(|(name, value)| (name == "code").then(|| value.into_owned()))
        .expect("code");
    let grant = client
        .exchange(&ExchangeRequest {
            client_id: &client_id,
            code: &code,
            code_verifier: VERIFIER,
            redirect_uri: Some(REDIRECT),
            resource: Resources(&[RESOURCE]),
        })
        .await
        .expect("exchange");
    let access = grant.access_token.expose();
    let Introspection::Active(active) = client.introspect(access, RESOURCE).await.expect("live")
    else {
        panic!("active")
    };
    assert!(
        matches!(active, strongroom::client::ActiveToken::Grant { device_id, .. } if device_id == Some(phone_device))
    );

    let ended = client.revoke_device(user(), phone_device).await.expect("revoked");
    // Two session rows: the phone's rotated token and its successor.
    assert_eq!((ended.revoked, ended.revoked_sessions, ended.revoked_grants), (true, 2, 1));
    assert_eq!(members.me(&phone.token).await.err(), Some(PublicError::InvalidSession));
    assert_eq!(client.introspect(access, RESOURCE).await, Ok(Introspection::Inactive));
    members.me(&laptop).await.expect("the laptop stays signed in");
    assert_eq!(client.devices(user()).await.expect("devices").len(), 1);

    // A revoked device takes no new grant, and that is not the client's error.
    let again =
        transaction::approve(&client, &oauth, &consumed, laptop.expose(), Some(phone_device)).await;
    assert_eq!(again, Err(transaction::ApprovalError::InvalidDevice));
    drop((service, public));
    drop_schema(pool, &config).await;
}

/// A current code for a base32 TOTP `secret`, found with the kernel's own check.
fn totp_code(secret: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits = secret.bytes().flat_map(|byte| {
        let value = ALPHABET.iter().position(|&letter| letter == byte).expect("base32");
        (0..5).rev().map(move |bit| u8::from(value >> bit & 1 == 1))
    });
    let seed: [u8; 20] = std::array::from_fn(|_| {
        (0..8).fold(0, |byte, _| byte << 1 | bits.next().expect("160 bits"))
    });
    let now = jiff::Timestamp::now().as_second();
    (0..1_000_000)
        .map(|code| format!("{code:06}"))
        // The current step's code: it stays valid across one step boundary.
        .find(|code| strongroom_core::auth::totp::matching_step(&seed, now, code) == Some(now / 30))
        .expect("a matching code")
}

#[tokio::test]
#[ignore = "needs disposable PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_enrols_totp_answers_the_second_factor_on_a_device_and_removes_it() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let key_file = std::env::temp_dir()
        .join(format!("strongroom-mfa-{}.key", operation_id().expect("random")));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&key_file)
        .and_then(|mut file| {
            std::io::Write::write_all(&mut file, b"0123456789abcdef0123456789abcdef")
        })
        .expect("key file");
    let mut config = delegating_with_mfa(&key_file);
    std::fs::remove_file(&key_file).expect("the key was read");
    let pool = prepared(&mut config).await;
    let public = listen_public(&pool, &config).await;
    let members = PublicClient::new(&public.base, "users").expect("client");
    let login = || members.login(IdentityKind::Email, "same@example.test", "seeded-password", None);
    let Ok(Login::Session { token, .. }) = login().await else { panic!("a session") };

    let pending = members.begin_totp(&token).await.expect("a seed");
    assert!(pending.otpauth_uri.expose().contains(pending.secret.expose()));
    assert!(!format!("{pending:?}").contains(pending.secret.expose()));
    let wrong = members.confirm_totp(&token, "000000x").await;
    assert!(matches!(wrong, Err(PublicError::InvalidRequest { .. })), "{wrong:?}");
    let codes = members
        .confirm_totp(&token, &totp_code(pending.secret.expose()))
        .await
        .expect("enrolled")
        .recovery_codes;
    assert_eq!(codes.len(), 10);
    assert_eq!(members.begin_totp(&token).await.err(), Some(PublicError::MfaEnrolled));

    // The next login owes the factor, and the device is declared with it.
    let Ok(Login::SecondFactor(owed)) = login().await else { panic!("a second factor") };
    let device = DeviceDeclaration { id: "p1", label: "Pixel 9", kind: DeviceKind::Native };
    let refused = members.second_factor(&owed.challenge, "000000x", Some(device), None).await;
    assert_eq!(refused.err(), Some(PublicError::InvalidCredentials));
    let Ok(Login::SecondFactor(owed)) = login().await else { panic!("a second factor") };
    let answered =
        members.second_factor(&owed.challenge, codes[0].expose(), Some(device), None).await;
    let Ok(Login::Session { token: second, issued }) = answered else { panic!("{answered:?}") };
    assert!(issued.device_id.is_some());
    assert_eq!(members.me(&second).await.expect("me").device_id, issued.device_id);

    // Removal needs the password and a factor; afterwards a login owes nothing.
    let mut proof = OidcStepUp { password: Some("seeded-password"), ..OidcStepUp::default() };
    assert_eq!(
        members.remove_totp(&second, &proof).await.err(),
        Some(PublicError::InvalidCredentials)
    );
    proof.code = Some(codes[1].expose());
    members.remove_totp(&second, &proof).await.expect("removed");
    assert!(matches!(login().await, Ok(Login::Session { .. })));
    drop(public);
    drop_schema(pool, &config).await;
}

/// Passkeys on, for the origin the software authenticator signs for.
const WEBAUTHN: &str = "\n[accounts.users.webauthn]\nrp_id = \"example.test\"\n\
                        rp_name = \"Strongroom\"\norigins = [\"https://app.example.test\"]\n";

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn postgres_sdk_enrols_a_security_key_answers_the_second_factor_with_it_and_removes_it() {
    use crate::test_support::SoftKey;
    use strongroom::login::{PasskeyAssertion, PasskeyRegistration, PasskeyRemove};

    let mut config = delegating(WEBAUTHN);
    let pool = prepared(&mut config).await;
    let state = ServiceState::new(pool.clone(), &config, &keys(), Arc::default()).expect("state");
    let service = listen(state, &config).await;
    let public = listen_public(&pool, &config).await;
    let client = sdk(&service);
    let members = PublicClient::new(&public.base, "users").expect("client");
    let login = || members.login(IdentityKind::Email, "same@example.test", "seeded-password", None);
    let Ok(Login::Session { token, .. }) = login().await else { panic!("a session") };
    let password = OidcStepUp { password: Some("seeded-password"), ..OidcStepUp::default() };

    let mut key = SoftKey::new();
    let begun = members
        .begin_security_key_registration(&token, &password, Some("Ada"))
        .await
        .expect("creation options");
    let asked = &begun.options["publicKey"];
    assert_eq!(asked["authenticatorSelection"]["residentKey"], "discouraged");
    assert_eq!(asked["hints"], json!(["security-key"]));
    let attestation = key.register(&begun.options);
    let registration =
        PasskeyRegistration { ceremony: &begun.ceremony, attestation: &attestation, label: "Key" };
    let registered = members.register_passkey(&token, &registration).await.expect("registered");
    assert_eq!(registered.recovery_codes.len(), 10);
    let listed = client.passkeys(user()).await.expect("passkeys");
    let [only] = listed.as_slice() else { panic!("one key: {listed:?}") };
    assert_eq!(
        (only.credential_id, only.label.as_str(), only.second_factor_only, only.aaguid),
        (registered.credential_id, "Key", true, None)
    );

    // The next login owes the factor, and the key answers it.
    let Ok(Login::SecondFactor(owed)) = login().await else { panic!("a second factor") };
    let begun = members.begin_passkey(Some(&owed.challenge), None).await.expect("request options");
    let assertion = key.sign(&begun.options, None, true);
    let answer = PasskeyAssertion {
        challenge: Some(&owed.challenge),
        ceremony: &begun.ceremony,
        assertion: &assertion,
    };
    let answered = members.passkey(&answer, None, None).await;
    let Ok(Login::Session { token: second, .. }) = answered else { panic!("{answered:?}") };
    assert!(client.passkeys(user()).await.expect("passkeys")[0].last_used_at.is_some());

    // Removal is guarded: the password, and the key itself as the fresh factor.
    let step_up = members.begin_passkey_step_up(&second).await.expect("step-up options");
    let assertion = key.sign(&step_up.options, None, true);
    let proof =
        OidcStepUp { ceremony: Some(&step_up.ceremony), assertion: Some(&assertion), ..password };
    let removal = PasskeyRemove { credential_id: registered.credential_id, proof };
    members.remove_passkey(&second, &removal).await.expect("removed");
    assert_eq!(client.passkeys(user()).await, Ok(Vec::new()));
    drop((service, public));
    drop_schema(pool, &config).await;
}

/// A second-factor-only key of the seeded member, attested as `model`,
/// inserted directly.
async fn add_security_key(pool: &sqlx::PgPool, model: Uuid) {
    sqlx::query(
        "WITH identity AS (
             INSERT INTO identities (org_id, user_id, kind, value, state)
             SELECT org_id, user_id, 'webauthn', uuidv7()::text, 'Verified'
             FROM accounts WHERE user_id = $1 RETURNING id
         )
         INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash, passkey,
                                  webauthn_id, sign_count, backup_eligible, backup_state,
                                  label, discoverable, aaguid)
         SELECT $1, id, 'webauthn', 'Active', '', '{}'::jsonb, uuid_send(uuidv7()), 0,
                false, false, 'YubiKey', false, $2
         FROM identity",
    )
    .bind(user())
    .bind(model)
    .execute(pool)
    .await
    .expect("security key");
}

fn url_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// Registers a client through the adapter, authorizes it, and consumes the
/// member's transaction once: the client ID and the transaction to approve.
async fn consented(
    client: &ServiceClient,
    oauth: &OAuthConfig,
) -> (String, AuthorizationTransaction) {
    // Registration through the adapter: explicit `none`, always dynamic.
    let registered = registration::register(
        client,
        json!({"client_name": "Claude", "redirect_uris": [REDIRECT], "token_endpoint_auth_method": "none"})
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(registered.status, 201, "{}", registered.body);
    let client_id =
        serde_json::from_str::<serde_json::Value>(&registered.body).expect("json")["client_id"]
            .as_str()
            .expect("client id")
            .to_owned();
    assert_eq!(client.client(&client_id).await.expect("lookup").expect("known").origin, "dynamic");

    // Authorization: parse, Strongroom's check, a transaction, the member's approval.
    let query = format!(
        "response_type=code&client_id={client_id}&redirect_uri={}&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&scope=read&state=s1",
        url_encode(REDIRECT)
    );
    let Decision::Consent(consent) = authorize::authorize(client, oauth, &query).await else {
        panic!("consent");
    };
    // Never an open redirect: several resources with an unknown client, or with
    // a redirect URI the client never registered, are local errors.
    let several = format!(
        "{query}&resource={}&resource={}",
        url_encode(RESOURCE),
        url_encode("https://rog.usaid.com/files")
    );
    let unknown = several.replace(&client_id, &Uuid::max().to_string());
    assert_eq!(
        authorize::authorize(client, oauth, &unknown).await,
        Decision::Local(authorize::LocalError::UnknownClient)
    );
    let elsewhere = several.replace(&url_encode(REDIRECT), &url_encode("https://evil.test/cb"));
    assert_eq!(
        authorize::authorize(client, oauth, &elsewhere).await,
        Decision::Local(authorize::LocalError::RedirectMismatch)
    );
    // With both valid, several resources go back to the registered URI only.
    let Decision::Redirect(location) = authorize::authorize(client, oauth, &several).await else {
        panic!("redirect");
    };
    assert!(location.starts_with(&format!("{REDIRECT}?error=invalid_target")), "{location}");
    let store = MemoryTransactionStore::default();
    let pending =
        AuthorizationTransaction::new(consent, "browser", transaction::DEFAULT_TTL).expect("tx");
    store.put(pending.clone()).await.expect("put");
    let consumed = store.consume(&pending.id, "browser").await.expect("consumed once");
    assert!(store.consume(&pending.id, "browser").await.is_none());
    (client_id, consumed)
}
