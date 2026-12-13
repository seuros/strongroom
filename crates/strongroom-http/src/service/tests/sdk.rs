//! The `strongroom` SDK against a real service listener: its typed client over
//! plain HTTP, and its OAuth adapter driving the delegation routes, through a
//! disposable PostgreSQL 18 schema.

use super::*;
use serde_json::json;
use strongroom::client::{
    Disconnect, ExchangeRequest, Introspection, PageRequest, PersonalTokenRequest, Registration,
    Resources, ServiceClient, ServiceError, ServiceKey, operation_id,
};
use strongroom::oauth::authorize::{self, Decision};
use strongroom::oauth::transaction::{
    self, AuthorizationTransaction, MemoryTransactionStore, TransactionStore,
};
use strongroom::oauth::{OAuthConfig, bearer, registration, token};

use super::delegation::{CHALLENGE, REDIRECT, RESOURCE, VERIFIER, delegating, session_token};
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
        transaction::approve(&client, &oauth, &consumed, &session).await.expect("approved");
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
    let again = transaction::approve(&client, &oauth, &consumed, &session).await.expect("again");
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
