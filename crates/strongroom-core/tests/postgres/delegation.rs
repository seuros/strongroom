//! Delegated grants against a real schema: the code state machine, refresh
//! rotation with family-wide reuse detection, introspection, disconnects with
//! their receipts, the account-wide hooks, reversible denials, retirement and
//! retention.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use strongroom_core::auth::account_control::{
    reinstate_account, revoke_user_sessions, suspend_account,
};
use strongroom_core::auth::delegation::{
    Admission, AuthorizationCode, ClientOrigin, CodeIssue, CodeRequest, DelegationError,
    DisconnectRequest, Disconnection, Exchange, ExchangeRequest, Introspection, IssuedGrant,
    ListLimit, Refresh, RefreshRequest, Registration, Retirement, admit_metadata_client,
    check_authorization, client as find_client, disconnect, exchange_code, introspect, issue_code,
    list_grants, metadata_client, refresh_grant, register_client, retire_client,
};
use strongroom_core::auth::password_change::{PasswordChange, change_password};
use strongroom_core::auth::personal_token::{
    PersonalTokenIssue, PersonalTokenRequest, create_personal_token,
};
use strongroom_core::auth::recovery::{RecoveryIssue, complete_recovery, issue_recovery};
use strongroom_core::auth::session::SessionScope;
use strongroom_core::config::{DelegationConfig, PasswordPolicy, RecoveryTtl, RetentionConfig};
use strongroom_core::db::prune::{DelegationRetention, PruneReport, prune};

use super::registration::scope;

pub const RESOURCE: &str = "https://rog.usaid.com/mcp";
pub const OTHER_RESOURCE: &str = "https://rog.usaid.com/files";
pub const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
/// RFC 7636 Appendix B.
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const APPROVED: &str = "read write";

/// Another app of the seeded org, which the seeded user is granted too.
pub const OTHER_APP: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00d3);
const SECOND_USER: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00d4);
const SECOND_IDENTITY: Uuid = Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_00d5);

/// Both resources, every other key at its default.
pub fn policy() -> DelegationConfig {
    let policy = DelegationConfig::with_resources([RESOURCE.to_owned(), OTHER_RESOURCE.to_owned()]);
    policy.validate().expect("test policy");
    policy
}

/// `policy()` without `RESOURCE`: a resource removed from the configuration.
pub fn without_resource() -> DelegationConfig {
    DelegationConfig { resources: vec![OTHER_RESOURCE.to_owned()], ..policy() }
}

pub fn other_scope() -> SessionScope {
    SessionScope { app_id: OTHER_APP, ..scope(0) }
}

pub async fn grant_other_app(pool: &PgPool) {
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

/// A second member of the seeded namespace, with the seed's password.
async fn second_member(pool: &PgPool) -> LoginResult {
    sqlx::raw_sql(AssertSqlSafe(format!(
        "INSERT INTO users (id) VALUES ('{SECOND_USER}');
         INSERT INTO accounts (user_id, org_id, state) VALUES ('{SECOND_USER}', '{ORG}', 'Active');
         INSERT INTO app_grants (user_id, app_id, state) VALUES ('{SECOND_USER}', '{APP}', 'Granted');
         INSERT INTO identities (id, org_id, user_id, kind, value, state)
         VALUES ('{SECOND_IDENTITY}', '{ORG}', '{SECOND_USER}', 'email', 'second@example.com',
                 'Verified');"
    )))
    .execute(pool)
    .await
    .expect("second member");
    sqlx::query(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'password', 'Active', $3)",
    )
    .bind(SECOND_USER)
    .bind(SECOND_IDENTITY)
    .bind(SEED_HASH.as_str())
    .execute(pool)
    .await
    .expect("second credential");
    login_as(pool, APP, "second@example.com").await
}

pub async fn login_as(pool: &PgPool, app_id: Uuid, identity: &str) -> LoginResult {
    let request = LoginRequest {
        org_id: ORG,
        app_id,
        identity_kind: "email",
        identity,
        password: "password123",
    };
    login_with_password(pool, request, SessionTtl::from_secs(3600).expect("ttl"))
        .await
        .expect("login")
}

pub async fn register_in(pool: &PgPool, scope: SessionScope, name: &str) -> Uuid {
    match register_client(
        pool,
        scope,
        &policy(),
        ClientOrigin::Dynamic,
        name,
        &[REDIRECT.to_owned()],
    )
    .await
    .expect("register")
    {
        Registration::Registered(client) => client.client_id,
        other => panic!("expected a registration, got {other:?}"),
    }
}

pub async fn client(pool: &PgPool) -> Uuid {
    register_in(pool, scope(0), "Claude").await
}

pub const fn code_request(session: &SessionToken, client_id: Uuid) -> CodeRequest<'_> {
    CodeRequest {
        session,
        client_id,
        redirect_uri: REDIRECT,
        resource: RESOURCE,
        code_challenge: CHALLENGE,
        approved_scope: APPROVED,
    }
}

/// A pending code's wire form.
pub async fn code_in(
    pool: &PgPool,
    scope: SessionScope,
    session: &SessionToken,
    client_id: Uuid,
) -> String {
    match issue_code(pool, scope, &policy(), code_request(session, client_id)).await.expect("code")
    {
        CodeIssue::Issued(issued) => issued.code.expose().to_string(),
        other => panic!("expected a code, got {other:?}"),
    }
}

pub async fn mint_code(pool: &PgPool, session: &SessionToken, client_id: Uuid) -> String {
    code_in(pool, scope(0), session, client_id).await
}

pub const fn redeem(client_id: Uuid, code: &str) -> ExchangeRequest<'_> {
    ExchangeRequest { client_id, code, code_verifier: VERIFIER, redirect_uri: None, resources: &[] }
}

pub async fn exchange(pool: &PgPool, request: ExchangeRequest<'_>) -> Exchange {
    exchange_code(pool, scope(0), &policy(), request).await.expect("exchange")
}

pub fn issued(exchange: Exchange) -> IssuedGrant {
    match exchange {
        Exchange::Issued(grant) => grant,
        other => panic!("expected a grant, got {other:?}"),
    }
}

/// A fresh grant of the session's member to the client, in `scope`.
pub async fn grant_in(
    pool: &PgPool,
    scope: SessionScope,
    session: &SessionToken,
    client_id: Uuid,
) -> IssuedGrant {
    let code = code_in(pool, scope, session, client_id).await;
    issued(exchange_code(pool, scope, &policy(), redeem(client_id, &code)).await.expect("exchange"))
}

pub async fn mint_grant(pool: &PgPool, session: &SessionToken, client_id: Uuid) -> IssuedGrant {
    grant_in(pool, scope(0), session, client_id).await
}

const fn refresh_request(client_id: Uuid, token: &str) -> RefreshRequest<'_> {
    RefreshRequest { client_id, refresh_token: token, scope: None, resources: &[] }
}

async fn refresh(pool: &PgPool, request: RefreshRequest<'_>) -> Refresh {
    refresh_grant(pool, scope(0), &policy(), request).await.expect("refresh")
}

fn refreshed(refresh: Refresh) -> IssuedGrant {
    match refresh {
        Refresh::Issued(grant) => grant,
        other => panic!("expected a refresh, got {other:?}"),
    }
}

/// Moves the grant's unspent token back past the minimum refresh interval.
async fn age_unspent(pool: &PgPool, grant_id: Uuid) {
    sqlx::query(
        "UPDATE delegated_refresh_tokens SET issued_at = issued_at - interval '2 minutes'
         WHERE grant_id = $1 AND spent_at IS NULL",
    )
    .bind(grant_id)
    .execute(pool)
    .await
    .expect("age the unspent token");
}

/// Puts the grant's last retry a minimum interval behind it.
async fn age_retry(pool: &PgPool, grant_id: Uuid) {
    sqlx::query(
        "UPDATE delegated_grants SET retried_at = retried_at - interval '2 minutes' WHERE id = $1",
    )
    .bind(grant_id)
    .execute(pool)
    .await
    .expect("age the retry");
}

pub async fn grant_state(pool: &PgPool, grant_id: Uuid) -> (String, Option<String>) {
    sqlx::query_as("SELECT state, revoke_reason FROM delegated_grants WHERE id = $1")
        .bind(grant_id)
        .fetch_one(pool)
        .await
        .expect("grant state")
}

pub async fn live(pool: &PgPool, scope: SessionScope, token: &str) -> bool {
    !matches!(
        introspect(pool, scope, &policy(), token, RESOURCE).await.expect("introspect"),
        Introspection::Inactive
    )
}

/// `(event_type, app_id, reason)` of every delegation event, oldest first.
pub async fn delegation_events(pool: &PgPool) -> Vec<(String, Uuid, Option<String>)> {
    sqlx::query_as(
        "SELECT event_type, app_id, meta->>'reason' FROM events
         WHERE event_type LIKE 'Delegation%' OR event_type LIKE 'PersonalToken%'
         ORDER BY at, id",
    )
    .fetch_all(pool)
    .await
    .expect("delegation events")
}

/// The stored digest of a code's wire form, as Strongroom computes it.
pub fn code_digest(code: &str) -> Vec<u8> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use sha2::{Digest, Sha256};

    let mut secret = [0; 32];
    Base64UrlUnpadded::decode(&code["sra1_".len()..], &mut secret).expect("code encoding");
    let mut hasher = Sha256::new();
    hasher.update(b"strongroom:delegation-code:v1:");
    hasher.update(secret);
    hasher.finalize().to_vec()
}

/// Asserts the exchange is `invalid_grant`.
async fn refused(pool: &PgPool, request: ExchangeRequest<'_>) {
    assert_matches!(exchange(pool, request).await, Exchange::InvalidGrant);
}

/// `(failed_attempts, invalidated, consumed)` of one code.
async fn code_attempts(pool: &PgPool, code: &str) -> (i16, bool, bool) {
    sqlx::query_as(
        "SELECT failed_attempts, invalidated_at IS NOT NULL, consumed_at IS NOT NULL
         FROM delegated_codes WHERE digest = $1",
    )
    .bind(code_digest(code))
    .fetch_one(pool)
    .await
    .expect("code state")
}

/// A `UUIDv7` whose timestamp is `offset` from now (negative: in the past).
pub fn operation_at(offset_ms: i64) -> Uuid {
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let now = Timestamp::now().as_millisecond();
    let ms = u128::try_from(now + offset_ms).expect("positive time");
    let random = u128::from(NONCE.fetch_add(1, Ordering::Relaxed));
    Uuid::from_u128((ms << 80) | (0x7 << 76) | (0b10 << 62) | random)
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn issue_exchange_introspect_refresh_and_scope_narrowing() {
    let (pool, schema) = seeded_database("dlg_flow").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let approval = check_authorization(
        &pool,
        scope(0),
        &policy(),
        strongroom_core::auth::delegation::AuthorizationRequest {
            client_id,
            response_type: "code",
            redirect_uri: REDIRECT,
            resources: &[RESOURCE],
            code_challenge: CHALLENGE,
            code_challenge_method: "S256",
            scope: APPROVED,
        },
    )
    .await
    .expect("check")
    .expect("approved");
    assert_eq!(
        (approval.redirect_uri.as_str(), approval.client_origin),
        (REDIRECT, ClientOrigin::Dynamic)
    );

    let first = mint_grant(&pool, &session.token, client_id).await;
    assert_eq!((first.user_id, first.client_id), (USER, client_id));
    assert_eq!((first.resource.as_str(), first.scope.as_str()), (RESOURCE, APPROVED));
    // The database's clock decides; allow it to drift a little from this host's.
    let now = Timestamp::now();
    let skew = Duration::from_secs(60);
    assert!(
        first.access_expires_at > now - skew
            && first.access_expires_at <= now + Duration::from_secs(3600) + skew,
        "{} vs {now}",
        first.access_expires_at
    );
    assert!(first.refresh_expires_at > now + Duration::from_hours(29 * 24));
    // Only digests are stored.
    let stored: Vec<u8> =
        sqlx::query_scalar("SELECT access_digest FROM delegated_grants WHERE id = $1")
            .bind(first.grant_id)
            .fetch_one(&pool)
            .await
            .expect("digest");
    assert_eq!(stored.len(), 32);
    let absolute: bool = sqlx::query_scalar(
        "SELECT absolute_expires_at = 'infinity' FROM delegated_grants WHERE id = $1",
    )
    .bind(first.grant_id)
    .fetch_one(&pool)
    .await
    .expect("absolute");
    assert!(absolute, "no cap configured: the grant lives while it is refreshed");

    let access = first.access_token.expose();
    match introspect(&pool, scope(0), &policy(), &access, RESOURCE).await.expect("introspect") {
        Introspection::Grant(found) => {
            assert_eq!(
                (found.grant_id, found.client_id, found.user_id),
                (first.grant_id, client_id, USER)
            );
            assert_eq!(found.scope, APPROVED);
            assert!(found.identity_verified);
            assert_eq!(found.expires_at, first.access_expires_at);
        }
        other => panic!("expected an active grant, got {other:?}"),
    }
    // Two resources in one namespace: the token is for one of them only.
    assert_eq!(
        introspect(&pool, scope(0), &policy(), &access, OTHER_RESOURCE).await.expect("other"),
        Introspection::Inactive
    );
    assert_eq!(
        introspect(&pool, scope(0), &policy(), "srd1_nope", RESOURCE).await.expect("junk"),
        Introspection::Inactive
    );

    let listed = list_grants(&pool, scope(0), USER, None, ListLimit::DEFAULT).await.expect("list");
    assert_eq!((listed.items.len(), listed.next), (1, None));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn refresh_narrows_and_never_widens_the_scope() {
    let (pool, schema) = seeded_database("dlg_scope").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let first = mint_grant(&pool, &session.token, client_id).await;
    let access = first.access_token.expose();
    // The first refresh after the exchange is not throttled: no refresh came before it.
    let refresh_token = first.refresh_token.expose();
    let narrowed = refreshed(
        refresh(
            &pool,
            RefreshRequest { scope: Some("read"), ..refresh_request(client_id, &refresh_token) },
        )
        .await,
    );
    assert_eq!((narrowed.grant_id, narrowed.scope.as_str()), (first.grant_id, "read"));
    assert!(!live(&pool, scope(0), &access).await, "the replaced access token stops at once");
    assert!(live(&pool, scope(0), &narrowed.access_token.expose()).await);

    age_unspent(&pool, first.grant_id).await;
    let token = narrowed.refresh_token.expose();
    let equal = refreshed(
        refresh(
            &pool,
            RefreshRequest { scope: Some("write read"), ..refresh_request(client_id, &token) },
        )
        .await,
    );
    assert_eq!(equal.scope, "write read", "an equal scope is allowed");
    age_unspent(&pool, first.grant_id).await;
    let token = equal.refresh_token.expose();
    assert_matches!(
        refresh(
            &pool,
            RefreshRequest { scope: Some("read admin"), ..refresh_request(client_id, &token) }
        )
        .await,
        Refresh::InvalidScope
    );
    // Omitted means the approved scope; the refused widening changed nothing.
    let approved = refreshed(refresh(&pool, refresh_request(client_id, &token)).await);
    assert_eq!(approved.scope, APPROVED);

    let events = delegation_events(&pool).await;
    let types: Vec<&str> = events.iter().map(|(kind, ..)| kind.as_str()).collect();
    assert_eq!(
        types,
        [
            "DelegationClientRegister",
            "DelegationIssue",
            "DelegationRefresh",
            "DelegationRefresh",
            "DelegationRefresh"
        ]
    );
    assert!(events.iter().all(|(_, app, _)| *app == APP));
    let narrowed_meta: Option<String> = sqlx::query_scalar(
        "SELECT meta->>'access_scope' FROM events WHERE event_type = 'DelegationRefresh'
         ORDER BY at, id LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .expect("refresh meta");
    assert_eq!(narrowed_meta.as_deref(), Some("read"));
    let feed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE xact_id IS NOT NULL AND user_id = $1
           AND event_type LIKE 'Delegation%'",
    )
    .bind(USER)
    .fetch_one(&pool)
    .await
    .expect("feed events");
    assert_eq!(feed, 4, "grant events carry the member and the transaction for the feed");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn every_code_branch_in_order() {
    let (pool, schema) = seeded_database("dlg_branches").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let stranger = register_in(&pool, scope(0), "Stranger").await;

    // 1. Unknown.
    let unknown = AuthorizationCode::generate().expect("code").expose().to_string();
    refused(&pool, redeem(client_id, &unknown)).await;
    refused(&pool, redeem(client_id, "sra1_short")).await;

    let code = mint_code(&pool, &session.token, client_id).await;
    // 4. Another client: nothing changes, not even the failure count.
    refused(&pool, redeem(stranger, &code)).await;
    let bad_verifier = "x".repeat(43);
    refused(&pool, ExchangeRequest { code_verifier: &bad_verifier, ..redeem(stranger, &code) })
        .await;
    assert_eq!(code_attempts(&pool, &code).await, (0, false, false));
    // 5. A failed proof, another redirect URI, a malformed verifier: counted.
    refused(&pool, ExchangeRequest { code_verifier: &bad_verifier, ..redeem(client_id, &code) })
        .await;
    refused(
        &pool,
        ExchangeRequest {
            redirect_uri: Some("https://claude.ai/other"),
            ..redeem(client_id, &code)
        },
    )
    .await;
    refused(&pool, ExchangeRequest { code_verifier: "short", ..redeem(client_id, &code) }).await;
    assert_eq!(code_attempts(&pool, &code).await, (3, false, false));
    // 6. Another or several resources, with a valid client and proof.
    for resources in [&[OTHER_RESOURCE][..], &[RESOURCE, RESOURCE]] {
        assert_matches!(
            exchange(&pool, ExchangeRequest { resources, ..redeem(client_id, &code) }).await,
            Exchange::InvalidTarget
        );
    }
    assert_eq!(code_attempts(&pool, &code).await, (3, false, false));
    // 7. A reversible denial changes nothing: the code stays redeemable.
    sqlx::query("UPDATE identities SET state = 'Disabled' WHERE id = $1")
        .bind(IDENTITY)
        .execute(&pool)
        .await
        .expect("disable");
    refused(&pool, redeem(client_id, &code)).await;
    assert_eq!(code_attempts(&pool, &code).await, (3, false, false));
    sqlx::query("UPDATE identities SET state = 'Verified' WHERE id = $1")
        .bind(IDENTITY)
        .execute(&pool)
        .await
        .expect("re-enable");
    // 8. Issued, with the redirect URI and resource given and matching.
    let grant = issued(
        exchange(
            &pool,
            ExchangeRequest {
                redirect_uri: Some(REDIRECT),
                resources: &[RESOURCE],
                ..redeem(client_id, &code)
            },
        )
        .await,
    );
    assert_eq!(code_attempts(&pool, &code).await, (3, false, true));
    // 2. Consumed: an invalid replay changes nothing and never counts...
    refused(&pool, ExchangeRequest { code_verifier: &bad_verifier, ..redeem(client_id, &code) })
        .await;
    refused(&pool, redeem(stranger, &code)).await;
    assert_eq!(code_attempts(&pool, &code).await, (3, false, true));
    assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Granted");
    // ...a valid replay ends the grant it issued.
    refused(&pool, redeem(client_id, &code)).await;
    assert_eq!(
        grant_state(&pool, grant.grant_id).await,
        ("Revoked".to_owned(), Some("code_replay".to_owned()))
    );
    assert!(!live(&pool, scope(0), &grant.access_token.expose()).await);
    refused(&pool, redeem(client_id, &code)).await;
    assert_eq!(
        delegation_events(&pool)
            .await
            .iter()
            .filter(|(kind, ..)| kind == "DelegationRevoke")
            .count(),
        1,
        "a second replay of a revoked grant writes nothing"
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn expired_and_invalidated_codes_are_refused() {
    let (pool, schema) = seeded_database("dlg_expired").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let bad_verifier = "x".repeat(43);
    // 3. Expired, and invalidated by five failures.
    let expired = mint_code(&pool, &session.token, client_id).await;
    sqlx::query(
        "UPDATE delegated_codes SET expires_at = clock_timestamp() WHERE consumed_at IS NULL",
    )
    .execute(&pool)
    .await
    .expect("expire");
    refused(&pool, redeem(client_id, &expired)).await;
    let failing = mint_code(&pool, &session.token, client_id).await;
    for _ in 0..5 {
        refused(
            &pool,
            ExchangeRequest { code_verifier: &bad_verifier, ..redeem(client_id, &failing) },
        )
        .await;
    }
    assert_eq!(code_attempts(&pool, &failing).await, (5, true, false));
    refused(&pool, redeem(client_id, &failing)).await;
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn two_concurrent_valid_exchanges_issue_one_grant_and_the_replay_ends_it() {
    let (pool, schema) = seeded_database("dlg_race").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    for _ in 0..3 {
        let code = mint_code(&pool, &session.token, client_id).await;
        let (a, b) = tokio::join!(
            exchange(&pool, redeem(client_id, &code)),
            exchange(&pool, redeem(client_id, &code))
        );
        let grant = match (a, b) {
            (Exchange::Issued(grant), Exchange::InvalidGrant)
            | (Exchange::InvalidGrant, Exchange::Issued(grant)) => grant,
            other => panic!("expected one grant and one replay, got {other:?}"),
        };
        assert_eq!(
            grant_state(&pool, grant.grant_id).await,
            ("Revoked".to_owned(), Some("code_replay".to_owned()))
        );
    }
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM delegated_grants")
        .fetch_one(&pool)
        .await
        .expect("grants");
    assert_eq!(grants, 3, "one grant per code");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn first_grants_establish_a_provisional_client_without_writing_it() {
    let (pool, schema) = seeded_database("dlg_provisional").await;
    let first = issue(&pool).await;
    let second = second_member(&pool).await;
    let tight = DelegationConfig { max_provisional_clients: 1, max_dynamic_clients: 2, ..policy() };
    let register = async |name: &str| {
        register_client(
            &pool,
            scope(0),
            &tight,
            ClientOrigin::Dynamic,
            name,
            &[REDIRECT.to_owned()],
        )
        .await
        .expect("register")
    };
    let Registration::Registered(provisional) = register("One").await else {
        panic!("first registration");
    };
    assert_eq!(register("Two").await, Registration::QuotaExceeded, "the provisional pool is full");
    let version = async || -> String {
        sqlx::query_scalar("SELECT xmin::text FROM delegated_clients WHERE id = $1")
            .bind(provisional.client_id)
            .fetch_one(&pool)
            .await
            .expect("client version")
    };
    let before = version().await;
    let code_one = mint_code(&pool, &first.token, provisional.client_id).await;
    let code_two = mint_code(&pool, &second.token, provisional.client_id).await;
    let (one, two) = tokio::join!(
        exchange(&pool, redeem(provisional.client_id, &code_one)),
        exchange(&pool, redeem(provisional.client_id, &code_two))
    );
    let (one, two) = (issued(one), issued(two));
    assert_eq!((one.user_id, two.user_id), (USER, SECOND_USER));
    assert_eq!(version().await, before, "issuing a first grant writes nothing on the client");
    // Established now: the pool has room again, but the total still binds.
    assert_matches!(register("Two").await, Registration::Registered(_));
    assert_eq!(register("Three").await, Registration::QuotaExceeded, "two dynamic clients at most");
    // Preregistered clients count against neither budget.
    assert_matches!(
        register_client(
            &pool,
            scope(0),
            &tight,
            ClientOrigin::Preregistered,
            "Ops",
            &[REDIRECT.to_owned()]
        )
        .await
        .expect("preregister"),
        Registration::Registered(_)
    );
    let closed = DelegationConfig { dynamic_registration: false, ..policy() };
    assert_eq!(
        register_client(
            &pool,
            scope(0),
            &closed,
            ClientOrigin::Dynamic,
            "No",
            &[REDIRECT.to_owned()]
        )
        .await
        .expect("closed"),
        Registration::Closed
    );
    for (name, uris) in [
        ("", vec![REDIRECT.to_owned()]),
        ("Bad", vec![]),
        ("Bad", vec!["http://evil.test/cb".to_owned()]),
        ("Bad", vec!["https://a.test/cb?code=1".to_owned()]),
        ("Bad", vec![REDIRECT.to_owned(), REDIRECT.to_owned()]),
        ("Bad", vec![REDIRECT.to_owned(); 6]),
    ] {
        assert_matches!(
            register_client(&pool, scope(0), &policy(), ClientOrigin::Dynamic, name, &uris).await,
            Err(DelegationError::InvalidRequest)
        );
    }
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn registration_caps_hold_under_concurrent_registration() {
    let (pool, schema) = seeded_database("dlg_caps").await;
    let tight = DelegationConfig { max_provisional_clients: 3, max_dynamic_clients: 3, ..policy() };
    let attempts = (0..12).map(|n| {
        let pool = pool.clone();
        let tight = tight.clone();
        tokio::spawn(async move {
            register_client(
                &pool,
                scope(0),
                &tight,
                ClientOrigin::Dynamic,
                &format!("Spam {n}"),
                &[REDIRECT.to_owned()],
            )
            .await
            .expect("register")
        })
    });
    let mut registered = 0;
    let attempts: Vec<_> = attempts.collect();
    for attempt in attempts {
        if matches!(attempt.await.expect("task"), Registration::Registered(_)) {
            registered += 1;
        }
    }
    assert_eq!(registered, 3);
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM delegated_clients")
        .fetch_one(&pool)
        .await
        .expect("clients");
    assert_eq!(stored, 3);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn refresh_reuse_detection_spares_wrong_clients_and_resources() {
    let (pool, schema) = seeded_database("dlg_reuse").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let stranger = register_in(&pool, scope(0), "Stranger").await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let t0 = grant.refresh_token.expose();
    let t1 = refreshed(refresh(&pool, refresh_request(client_id, &t0)).await);
    // Inside the minimum interval: 429, nothing changes, the token still works later.
    let t1_wire = t1.refresh_token.expose();
    match refresh(&pool, refresh_request(client_id, &t1_wire)).await {
        Refresh::TooSoon(wait) => assert!(wait > Duration::ZERO && wait <= Duration::from_secs(60)),
        other => panic!("expected too soon, got {other:?}"),
    }
    age_unspent(&pool, grant.grant_id).await;
    let t2 = refreshed(refresh(&pool, refresh_request(client_id, &t1_wire)).await);
    // A spent ancestor from another client or for another resource changes nothing.
    assert_matches!(refresh(&pool, refresh_request(stranger, &t0)).await, Refresh::InvalidGrant);
    assert_matches!(
        refresh(
            &pool,
            RefreshRequest { resources: &[OTHER_RESOURCE], ..refresh_request(client_id, &t0) }
        )
        .await,
        Refresh::InvalidTarget
    );
    assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Granted");
    assert!(live(&pool, scope(0), &t2.access_token.expose()).await);
    // The non-immediate ancestor t0 is a theft signal: the whole grant ends.
    assert_matches!(refresh(&pool, refresh_request(client_id, &t0)).await, Refresh::InvalidGrant);
    assert_eq!(
        grant_state(&pool, grant.grant_id).await,
        ("Revoked".to_owned(), Some("refresh_reuse".to_owned()))
    );
    assert!(!live(&pool, scope(0), &t2.access_token.expose()).await);
    age_unspent(&pool, grant.grant_id).await;
    assert_matches!(
        refresh(&pool, refresh_request(client_id, &t2.refresh_token.expose())).await,
        Refresh::InvalidGrant
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn concurrent_refreshes_of_one_token_end_the_grant() {
    let (pool, schema) = seeded_database("dlg_refresh_race").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let token = grant.refresh_token.expose();
    let (a, b) = tokio::join!(
        refresh(&pool, refresh_request(client_id, &token)),
        refresh(&pool, refresh_request(client_id, &token))
    );
    assert_matches!(
        (a, b),
        (Refresh::Issued(_), Refresh::InvalidGrant) | (Refresh::InvalidGrant, Refresh::Issued(_))
    );
    assert_eq!(
        grant_state(&pool, grant.grant_id).await,
        ("Revoked".to_owned(), Some("refresh_reuse".to_owned())),
        "clients must serialize refreshes"
    );
    cleanup(&pool, &schema).await;
}

/// `policy()` admitting refresh retries for five minutes.
fn retrying_policy() -> DelegationConfig {
    DelegationConfig { refresh_retry_grace_seconds: 300, ..policy() }
}

async fn retry(pool: &PgPool, client_id: Uuid, token: &str) -> Refresh {
    refresh_grant(pool, scope(0), &retrying_policy(), refresh_request(client_id, token))
        .await
        .expect("refresh")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_lost_refresh_response_is_retried_until_the_new_pair_is_used() {
    let (pool, schema) = seeded_database("dlg_retry").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let t0 = grant.refresh_token.expose();
    // The first pair is lost on the way back; the retry, inside the minimum
    // interval of that refresh, gets another. A second retry is held to the
    // interval since the first, changes nothing, and passes once it is over.
    let lost = refreshed(retry(&pool, client_id, &t0).await);
    let second = refreshed(retry(&pool, client_id, &t0).await);
    assert_matches!(retry(&pool, client_id, &t0).await, Refresh::TooSoon(wait) if wait <= Duration::from_secs(60));
    assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Granted");
    age_retry(&pool, grant.grant_id).await;
    let kept = refreshed(retry(&pool, client_id, &t0).await);
    assert!(!live(&pool, scope(0), &lost.access_token.expose()).await);
    assert!(!live(&pool, scope(0), &second.access_token.expose()).await);
    let retries: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM events WHERE event_type = 'DelegationRefresh'
         AND meta->>'retry' = 'true'",
    )
    .fetch_one(&pool)
    .await
    .expect("retry events");
    assert_eq!(retries, 2);
    // Using the new access token closes the window: the spent token is reuse.
    assert!(live(&pool, scope(0), &kept.access_token.expose()).await);
    assert_matches!(retry(&pool, client_id, &t0).await, Refresh::InvalidGrant);
    assert_eq!(
        grant_state(&pool, grant.grant_id).await,
        ("Revoked".to_owned(), Some("refresh_reuse".to_owned()))
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_pair_a_retry_replaced_is_reuse() {
    let (pool, schema) = seeded_database("dlg_retry_replaced").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let t0 = grant.refresh_token.expose();
    let replaced = refreshed(retry(&pool, client_id, &t0).await);
    let _retried = refreshed(retry(&pool, client_id, &t0).await);
    // Two holders of one chain: whoever got the replaced pair ends the grant.
    age_unspent(&pool, grant.grant_id).await;
    assert_matches!(
        retry(&pool, client_id, &replaced.refresh_token.expose()).await,
        Refresh::InvalidGrant
    );
    assert_eq!(
        grant_state(&pool, grant.grant_id).await,
        ("Revoked".to_owned(), Some("refresh_reuse".to_owned()))
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_retry_needs_its_successor_unspent_and_the_grace_unexpired() {
    let (pool, schema) = seeded_database("dlg_retry_bounds").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    // The successor refresh token was spent: the ancestor is reuse.
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let t0 = grant.refresh_token.expose();
    let t1 = refreshed(retry(&pool, client_id, &t0).await);
    age_unspent(&pool, grant.grant_id).await;
    let _t2 = refreshed(retry(&pool, client_id, &t1.refresh_token.expose()).await);
    assert_matches!(retry(&pool, client_id, &t0).await, Refresh::InvalidGrant);
    assert_eq!(grant_state(&pool, grant.grant_id).await.1.as_deref(), Some("refresh_reuse"));
    // The spend is older than the grace: reuse.
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let t0 = grant.refresh_token.expose();
    let _t1 = refreshed(retry(&pool, client_id, &t0).await);
    sqlx::query(
        "UPDATE delegated_refresh_tokens SET spent_at = spent_at - interval '301 seconds'
         WHERE grant_id = $1 AND spent_at IS NOT NULL",
    )
    .bind(grant.grant_id)
    .execute(&pool)
    .await
    .expect("age the spend");
    assert_matches!(retry(&pool, client_id, &t0).await, Refresh::InvalidGrant);
    assert_eq!(grant_state(&pool, grant.grant_id).await.1.as_deref(), Some("refresh_reuse"));
    // Off (the default): the first retry is reuse.
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let t0 = grant.refresh_token.expose();
    let _t1 = refreshed(refresh(&pool, refresh_request(client_id, &t0)).await);
    assert_matches!(refresh(&pool, refresh_request(client_id, &t0)).await, Refresh::InvalidGrant);
    assert_eq!(grant_state(&pool, grant.grant_id).await.1.as_deref(), Some("refresh_reuse"));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn the_refresh_trims_its_own_history_without_any_pruning() {
    let (pool, schema) = seeded_database("dlg_history").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let t0 = grant.refresh_token.expose();
    let t1 =
        refreshed(refresh(&pool, refresh_request(client_id, &t0)).await).refresh_token.expose();
    // t0 was spent 31 days ago, as far as the history knows.
    sqlx::query(
        "UPDATE delegated_refresh_tokens SET spent_at = clock_timestamp() - interval '31 days'
         WHERE grant_id = $1 AND spent_at IS NOT NULL",
    )
    .bind(grant.grant_id)
    .execute(&pool)
    .await
    .expect("age t0");
    age_unspent(&pool, grant.grant_id).await;
    let t2 = refreshed(refresh(&pool, refresh_request(client_id, &t1)).await);
    let rows: Vec<bool> = sqlx::query_scalar(
        "SELECT spent_at IS NULL FROM delegated_refresh_tokens WHERE grant_id = $1 ORDER BY issued_at",
    )
    .bind(grant.grant_id)
    .fetch_all(&pool)
    .await
    .expect("history");
    assert_eq!(rows, [false, true], "t0 deleted by the refresh itself; t1 spent, t2 unspent");
    // A deleted ancestor is unknown: refused, and not treated as a theft signal.
    assert_matches!(refresh(&pool, refresh_request(client_id, &t0)).await, Refresh::InvalidGrant);
    assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Granted");
    assert!(live(&pool, scope(0), &t2.access_token.expose()).await);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn expiries_are_recomputed_and_capped_by_the_absolute_deadline() {
    let (pool, schema) = seeded_database("dlg_deadline").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    // The original access token lapsed; ten minutes of absolute lifetime remain.
    sqlx::query(
        "UPDATE delegated_grants
         SET access_expires_at = clock_timestamp() - interval '1 minute',
             refresh_expires_at = clock_timestamp() + interval '5 minutes',
             absolute_expires_at = clock_timestamp() + interval '10 minutes'
         WHERE id = $1",
    )
    .bind(grant.grant_id)
    .execute(&pool)
    .await
    .expect("near the deadline");
    assert!(!live(&pool, scope(0), &grant.access_token.expose()).await);
    let token = grant.refresh_token.expose();
    let next = refreshed(refresh(&pool, refresh_request(client_id, &token)).await);
    let absolute: jiff_sqlx::Timestamp =
        sqlx::query_scalar("SELECT absolute_expires_at FROM delegated_grants WHERE id = $1")
            .bind(grant.grant_id)
            .fetch_one(&pool)
            .await
            .expect("absolute");
    assert_eq!(next.access_expires_at, absolute.to_jiff());
    assert_eq!(next.refresh_expires_at, absolute.to_jiff());
    assert!(live(&pool, scope(0), &next.access_token.expose()).await);

    // Past the lifetime, replay and reuse change nothing.
    sqlx::query(
        "UPDATE delegated_grants
         SET access_expires_at = clock_timestamp() - interval '2 minutes',
             refresh_expires_at = clock_timestamp() - interval '2 minutes',
             absolute_expires_at = clock_timestamp() - interval '1 minute'
         WHERE id = $1",
    )
    .bind(grant.grant_id)
    .execute(&pool)
    .await
    .expect("past the deadline");
    assert_matches!(
        refresh(&pool, refresh_request(client_id, &token)).await,
        Refresh::InvalidGrant
    );
    assert_eq!(grant_state(&pool, grant.grant_id).await, ("Granted".to_owned(), None));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_code_replay_past_the_grant_lifetime_changes_nothing() {
    let (pool, schema) = seeded_database("dlg_late_replay").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let code = mint_code(&pool, &session.token, client_id).await;
    let grant = issued(exchange(&pool, redeem(client_id, &code)).await);
    sqlx::query(
        "UPDATE delegated_grants
         SET access_expires_at = clock_timestamp() - interval '2 minutes',
             refresh_expires_at = clock_timestamp() - interval '2 minutes',
             absolute_expires_at = clock_timestamp() - interval '1 minute'
         WHERE id = $1",
    )
    .bind(grant.grant_id)
    .execute(&pool)
    .await
    .expect("past the deadline");
    assert_matches!(exchange(&pool, redeem(client_id, &code)).await, Exchange::InvalidGrant);
    assert_eq!(grant_state(&pool, grant.grant_id).await, ("Granted".to_owned(), None));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn reversible_denials_deny_while_they_last() {
    let (pool, schema) = seeded_database("dlg_denials").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    let access = grant.access_token.expose();
    let token = grant.refresh_token.expose();
    let pending = mint_code(&pool, &session.token, client_id).await;

    // A SQL identity disable denies; re-enabling allows again.
    sqlx::query("UPDATE identities SET state = 'Disabled' WHERE id = $1")
        .bind(IDENTITY)
        .execute(&pool)
        .await
        .expect("disable");
    assert!(!live(&pool, scope(0), &access).await);
    assert_matches!(
        refresh(&pool, refresh_request(client_id, &token)).await,
        Refresh::InvalidGrant
    );
    sqlx::query("UPDATE identities SET state = 'Verified' WHERE id = $1")
        .bind(IDENTITY)
        .execute(&pool)
        .await
        .expect("re-enable");
    assert!(live(&pool, scope(0), &access).await);

    // Removing a resource denies its code, access and refresh tokens.
    let removed = without_resource();
    assert_eq!(
        introspect(&pool, scope(0), &removed, &access, RESOURCE).await.expect("removed"),
        Introspection::Inactive
    );
    assert_matches!(
        refresh_grant(&pool, scope(0), &removed, refresh_request(client_id, &token))
            .await
            .expect("refresh"),
        Refresh::InvalidGrant
    );
    assert_matches!(
        exchange_code(&pool, scope(0), &removed, redeem(client_id, &pending))
            .await
            .expect("exchange"),
        Exchange::InvalidGrant
    );
    assert_matches!(
        issue_code(&pool, scope(0), &removed, code_request(&session.token, client_id))
            .await
            .expect("code"),
        CodeIssue::InvalidTarget
    );
    assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Granted");
    // Re-adding it restores every one of them.
    assert!(live(&pool, scope(0), &access).await);
    refreshed(refresh(&pool, refresh_request(client_id, &token)).await);
    issued(exchange(&pool, redeem(client_id, &pending)).await);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_foreign_namespace_sees_nothing() {
    let (pool, schema) = seeded_database("dlg_foreign").await;
    grant_other_app(&pool).await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let code = mint_code(&pool, &session.token, client_id).await;
    let other = other_scope();
    // The other app's namespace knows neither the client, nor the code, nor the grant.
    assert!(find_client(&pool, other, client_id).await.expect("lookup").is_none());
    assert_matches!(
        exchange_code(&pool, other, &policy(), redeem(client_id, &code))
            .await
            .expect("foreign exchange"),
        Exchange::InvalidGrant
    );
    let grant = issued(exchange(&pool, redeem(client_id, &code)).await);
    assert!(!live(&pool, other, &grant.access_token.expose()).await);
    assert_matches!(
        refresh_grant(
            &pool,
            other,
            &policy(),
            refresh_request(client_id, &grant.refresh_token.expose())
        )
        .await
        .expect("foreign refresh"),
        Refresh::InvalidGrant
    );
    // A session of this app cannot consent for the other app's namespace.
    assert_matches!(
        issue_code(&pool, other, &policy(), code_request(&session.token, client_id))
            .await
            .expect("code"),
        CodeIssue::InvalidClient
    );
    assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Granted");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn disconnect_ends_one_clients_grants_and_codes_for_one_member() {
    let (pool, schema) = seeded_database("dlg_disconnect").await;
    grant_other_app(&pool).await;
    let session = issue(&pool).await;
    let elsewhere = login_as(&pool, OTHER_APP, "user@example.com").await;
    let client_id = client(&pool).await;
    let kept_client = register_in(&pool, scope(0), "Kept").await;
    let foreign_client = register_in(&pool, other_scope(), "Foreign").await;
    let doomed = mint_grant(&pool, &session.token, client_id).await;
    let kept = mint_grant(&pool, &session.token, kept_client).await;
    let foreign = grant_in(&pool, other_scope(), &elsewhere.token, foreign_client).await;
    let pending = mint_code(&pool, &session.token, client_id).await;

    let request = DisconnectRequest { operation_id: operation_at(0), user_id: USER, client_id };
    assert_eq!(
        disconnect(&pool, scope(0), request).await.expect("disconnect"),
        Disconnection::Done { revoked_grants: 1, replayed: false }
    );
    assert_eq!(
        grant_state(&pool, doomed.grant_id).await,
        ("Revoked".to_owned(), Some("member".to_owned()))
    );
    assert_eq!(
        grant_state(&pool, kept.grant_id).await.0,
        "Granted",
        "the member's other clients stay"
    );
    assert_matches!(exchange(&pool, redeem(client_id, &pending)).await, Exchange::InvalidGrant);
    // A same-org client of another app is untouched and answered alike.
    let foreign_request = DisconnectRequest {
        operation_id: operation_at(0),
        user_id: USER,
        client_id: foreign_client,
    };
    assert_eq!(
        disconnect(&pool, scope(0), foreign_request).await.expect("foreign client"),
        Disconnection::Done { revoked_grants: 0, replayed: false }
    );
    assert_eq!(grant_state(&pool, foreign.grant_id).await.0, "Granted");

    // Commit, lost response, reconnect, retry: the new connection survives.
    let reconnected = mint_grant(&pool, &session.token, client_id).await;
    assert_eq!(
        disconnect(&pool, scope(0), request).await.expect("retry"),
        Disconnection::Done { revoked_grants: 1, replayed: true }
    );
    assert_eq!(grant_state(&pool, reconnected.grant_id).await.0, "Granted");
    // The same operation ID for another client is a conflict.
    assert_eq!(
        disconnect(&pool, scope(0), DisconnectRequest { client_id: kept_client, ..request })
            .await
            .expect("conflict"),
        Disconnection::Conflict
    );
    assert_eq!(grant_state(&pool, kept.grant_id).await.0, "Granted");
    // The same operation ID and target through another namespace reveal
    // nothing and sweep normally there.
    assert_eq!(
        disconnect(
            &pool,
            other_scope(),
            DisconnectRequest { client_id: foreign_client, ..request }
        )
        .await
        .expect("other namespace"),
        Disconnection::Done { revoked_grants: 1, replayed: false }
    );
    assert_eq!(grant_state(&pool, foreign.grant_id).await.0, "Revoked");
    let revokes: Vec<(Uuid, Option<String>)> = delegation_events(&pool)
        .await
        .into_iter()
        .filter(|(kind, ..)| kind == "DelegationRevoke")
        .map(|(_, app, reason)| (app, reason))
        .collect();
    assert_eq!(
        revokes,
        [(APP, Some("member".to_owned())), (OTHER_APP, Some("member".to_owned()))],
        "one event per grant, attributed to the grant's own app"
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn stale_future_or_non_v7_operations_are_refused() {
    let (pool, schema) = seeded_database("dlg_operation").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let first = mint_grant(&pool, &session.token, client_id).await;
    // A disconnect accepted 59 minutes ago, then a reconnect.
    let old = operation_at(-59 * 60_000);
    let request = DisconnectRequest { operation_id: old, user_id: USER, client_id };
    assert_matches!(
        disconnect(&pool, scope(0), request).await.expect("disconnect"),
        Disconnection::Done { revoked_grants: 1, .. }
    );
    assert_eq!(grant_state(&pool, first.grant_id).await.0, "Revoked");
    let reconnected = mint_grant(&pool, &session.token, client_id).await;
    // Once its receipt may be pruned, a delayed retry fails instead of sweeping.
    sqlx::query("DELETE FROM delegated_disconnects").execute(&pool).await.expect("prune receipt");
    for operation_id in [
        operation_at(-61 * 60_000),
        operation_at(2 * 60_000),
        Uuid::from_u128(0x0000_0000_0000_4000_8000_0000_0000_0001),
        Uuid::nil(),
    ] {
        assert_matches!(
            disconnect(&pool, scope(0), DisconnectRequest { operation_id, ..request }).await,
            Err(DelegationError::InvalidRequest),
            "{operation_id}"
        );
    }
    assert_eq!(grant_state(&pool, reconnected.grant_id).await.0, "Granted");
    let receipts: i64 = sqlx::query_scalar("SELECT count(*) FROM delegated_disconnects")
        .fetch_one(&pool)
        .await
        .expect("receipts");
    assert_eq!(receipts, 0, "a refusal writes nothing");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn disconnect_racing_an_exchange_leaves_no_live_grant() {
    let (pool, schema) = seeded_database("dlg_disconnect_race").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    // Disconnect first: the exchange finds its code invalidated.
    let code_a = mint_code(&pool, &session.token, client_id).await;
    let first = DisconnectRequest { operation_id: operation_at(0), user_id: USER, client_id };
    disconnect(&pool, scope(0), first).await.expect("disconnect");
    assert_matches!(exchange(&pool, redeem(client_id, &code_a)).await, Exchange::InvalidGrant);
    // Exchange first: the disconnect revokes the grant it issued.
    let code_b = mint_code(&pool, &session.token, client_id).await;
    let grant = issued(exchange(&pool, redeem(client_id, &code_b)).await);
    let second = DisconnectRequest { operation_id: operation_at(0), ..first };
    disconnect(&pool, scope(0), second).await.expect("disconnect");
    assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Revoked");
    // Truly concurrent, several times: whichever commits first, a grant the
    // exchange issued before the disconnect is revoked by it, and one issued
    // after it is a new connection.
    for _ in 0..5 {
        let code = mint_code(&pool, &session.token, client_id).await;
        let request = DisconnectRequest { operation_id: operation_at(0), ..first };
        let (exchanged, _) = tokio::join!(exchange(&pool, redeem(client_id, &code)), async {
            disconnect(&pool, scope(0), request).await.expect("disconnect")
        });
        let revoked: i32 = sqlx::query_scalar(
            "SELECT revoked_grants FROM delegated_disconnects WHERE operation_id = $1",
        )
        .bind(request.operation_id)
        .fetch_one(&pool)
        .await
        .expect("receipt");
        match exchanged {
            Exchange::Issued(grant) => {
                let (state, _) = grant_state(&pool, grant.grant_id).await;
                assert_eq!(state == "Revoked", revoked == 1, "{state} after {revoked}");
            }
            other => {
                assert_matches!(other, Exchange::InvalidGrant);
                assert_eq!(revoked, 0, "the disconnect came first and invalidated the code");
            }
        }
        // Start the next round with nothing live.
        let clear = DisconnectRequest { operation_id: operation_at(0), ..first };
        disconnect(&pool, scope(0), clear).await.expect("clear");
    }
    // A refresh after a disconnect finds the grant revoked.
    let grant = mint_grant(&pool, &session.token, client_id).await;
    disconnect(&pool, scope(0), DisconnectRequest { operation_id: operation_at(0), ..first })
        .await
        .expect("disconnect");
    assert_matches!(
        refresh(&pool, refresh_request(client_id, &grant.refresh_token.expose())).await,
        Refresh::InvalidGrant
    );
    cleanup(&pool, &schema).await;
}

/// A grant in each app of the org, a pending code and a personal token.
struct Holdings {
    here: IssuedGrant,
    there: IssuedGrant,
    pending: String,
    client_id: Uuid,
    token_id: Uuid,
}

async fn holdings(pool: &PgPool, session: &SessionToken) -> Holdings {
    grant_other_app(pool).await;
    let elsewhere = login_as(pool, OTHER_APP, "user@example.com").await;
    let client_id = client(pool).await;
    let other_client = register_in(pool, other_scope(), "Other").await;
    let here = mint_grant(pool, session, client_id).await;
    let there = grant_in(pool, other_scope(), &elsewhere.token, other_client).await;
    let pending = mint_code(pool, session, client_id).await;
    let request = PersonalTokenRequest { session, name: "CLI", resource: RESOURCE, scope: "read" };
    let PersonalTokenIssue::Issued(token) =
        create_personal_token(pool, scope(0), &policy(), request).await.expect("personal token")
    else {
        panic!("expected a personal token");
    };
    Holdings { here, there, pending, client_id, token_id: token.token_id }
}

/// Everything the account-wide sweep ends, ended, with `reason` on each event
/// attributed to the row's own app.
async fn assert_swept(pool: &PgPool, held: &Holdings, reason: &str) {
    for grant in [&held.here, &held.there] {
        assert_eq!(
            grant_state(pool, grant.grant_id).await,
            ("Revoked".to_owned(), Some(reason.to_owned()))
        );
    }
    assert_matches!(
        exchange(pool, redeem(held.client_id, &held.pending)).await,
        Exchange::InvalidGrant
    );
    let token: (String, Option<String>) =
        sqlx::query_as("SELECT state, revoke_reason FROM personal_access_tokens WHERE id = $1")
            .bind(held.token_id)
            .fetch_one(pool)
            .await
            .expect("personal token");
    assert_eq!(token, ("Revoked".to_owned(), Some(reason.to_owned())));
    let mut revokes: Vec<(String, Uuid, Option<String>)> = delegation_events(pool)
        .await
        .into_iter()
        .filter(|(kind, ..)| kind.ends_with("Revoke"))
        .collect();
    revokes.sort();
    assert_eq!(
        revokes,
        [
            ("DelegationRevoke".to_owned(), APP, Some(reason.to_owned())),
            ("DelegationRevoke".to_owned(), OTHER_APP, Some(reason.to_owned())),
            ("PersonalTokenRevoke".to_owned(), APP, Some(reason.to_owned())),
        ]
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn suspension_ends_every_delegation_and_reinstatement_revives_none() {
    let (pool, schema) = seeded_database("dlg_suspend").await;
    let session = issue(&pool).await;
    let held = holdings(&pool, &session.token).await;
    suspend_account(&pool, scope(0), USER).await.expect("suspend");
    assert_swept(&pool, &held, "suspension").await;
    reinstate_account(&pool, scope(0), USER).await.expect("reinstate");
    assert!(!live(&pool, scope(0), &held.here.access_token.expose()).await);
    assert_matches!(
        refresh(&pool, refresh_request(held.client_id, &held.here.refresh_token.expose())).await,
        Refresh::InvalidGrant
    );
    assert_eq!(grant_state(&pool, held.here.grant_id).await.0, "Revoked", "revocation is terminal");
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn sign_out_everywhere_ends_every_delegation() {
    let (pool, schema) = seeded_database("dlg_signout").await;
    let session = issue(&pool).await;
    let held = holdings(&pool, &session.token).await;
    revoke_user_sessions(&pool, scope(0), USER).await.expect("sign out everywhere");
    assert_swept(&pool, &held, "sign_out_all").await;
    // A code created and exchanged after it finds the session revoked.
    assert_matches!(
        issue_code(&pool, scope(0), &policy(), code_request(&session.token, held.client_id))
            .await
            .expect("code"),
        CodeIssue::InvalidSession
    );
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn recovery_ends_every_delegation() {
    let (pool, schema) = seeded_database("dlg_recovery").await;
    let session = issue(&pool).await;
    let held = holdings(&pool, &session.token).await;
    let RecoveryIssue::Issued(link) =
        issue_recovery(&pool, scope(0), "email", "user@example.com", RecoveryTtl::default())
            .await
            .expect("issue")
    else {
        panic!("expected a recovery link");
    };
    complete_recovery(
        &pool,
        scope(0),
        &link.token,
        "staple battery horse",
        &PasswordPolicy::default(),
    )
    .await
    .expect("recover");
    assert_swept(&pool, &held, "recovery").await;
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn password_change_ends_every_delegation() {
    let (pool, schema) = seeded_database("dlg_change").await;
    let session = issue(&pool).await;
    let held = holdings(&pool, &session.token).await;
    change_password(
        &pool,
        scope(0),
        &session.token,
        PasswordChange { current_password: "password123", new_password: "staple battery horse" },
        sessions(),
        &PasswordPolicy::default(),
    )
    .await
    .expect("change");
    assert_swept(&pool, &held, "password_change").await;
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn password_replacement_ends_every_delegation_on_both_paths() {
    use strongroom_core::auth::replacement::{
        PasswordReplacement, ReplacementFields, replace_password,
    };

    use super::passwords::attempt;
    use super::provision::{FIXTURE, import};

    const REPLACED: &str = "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxi";
    let (pool, schema) = seeded_database("dlg_replace").await;
    let receipt = import(&pool, FIXTURE, true).await;
    let session = attempt(&pool, "imported@example.test", "legacy-pässword").await.expect("login");
    let client_id = client(&pool).await;
    let first = mint_grant(&pool, &session.token, client_id).await;
    // The CLI path: no expected hash.
    let cli = PasswordReplacement::from_toml(include_str!("../fixtures/replace_password.toml"))
        .expect("document");
    replace_password(&pool, &cli, true).await.expect("cli replacement");
    assert_eq!(
        grant_state(&pool, first.grant_id).await,
        ("Revoked".to_owned(), Some("password_replace".to_owned()))
    );
    // The login with the new password upgrades its hash: the service path
    // compares against the current one.
    let second_session =
        attempt(&pool, "imported@example.test", "replaced-pässword").await.expect("new login");
    let second = mint_grant(&pool, &second_session.token, client_id).await;
    let service = |expected: &str| {
        let fields: ReplacementFields = serde_json::from_value(serde_json::json!({
            "source": "fixture",
            "external_id": "user-42",
            "expected_password_hash": expected,
            "password_hash": "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxa",
        }))
        .expect("fields");
        PasswordReplacement::scoped(ORG, APP, fields).expect("scoped")
    };
    // A stale expectation is refused before any sweep: nothing ends.
    replace_password(&pool, &service(REPLACED), true).await.expect_err("credential changed");
    assert_eq!(grant_state(&pool, second.grant_id).await.0, "Granted");
    let current: String = sqlx::query_scalar(
        "SELECT secret_hash FROM credentials WHERE user_id = $1 AND state = 'Active'",
    )
    .bind(receipt.user_id)
    .fetch_one(&pool)
    .await
    .expect("current hash");
    replace_password(&pool, &service(&current), true).await.expect("service replacement");
    assert_eq!(
        grant_state(&pool, second.grant_id).await,
        ("Revoked".to_owned(), Some("password_replace".to_owned()))
    );
    let attributed: Vec<Option<Uuid>> = sqlx::query_scalar(
        "SELECT user_id FROM events WHERE event_type = 'DelegationRevoke' ORDER BY at, id",
    )
    .fetch_all(&pool)
    .await
    .expect("events");
    assert_eq!(attributed, [Some(receipt.user_id), Some(receipt.user_id)]);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_failed_delegation_sweep_rolls_the_whole_account_action_back() {
    let (pool, schema) = seeded_database("dlg_rollback").await;
    let session = issue(&pool).await;
    let held = holdings(&pool, &session.token).await;
    let events_before = event_count(&pool).await;
    for (sql, locked) in [
        ("SELECT 1 FROM delegated_grants WHERE id = $1 FOR UPDATE", held.here.grant_id),
        ("SELECT 1 FROM personal_access_tokens WHERE id = $1 FOR UPDATE", held.token_id),
    ] {
        let mut holder = pool.begin().await.expect("holder");
        sqlx::query(sql).bind(locked).execute(&mut *holder).await.expect("hold a delegated row");
        for action in [
            "SELECT outcome FROM revoke_user_sessions($1, $2, $3)",
            "SELECT outcome FROM suspend_account($1, $2, $3)",
        ] {
            let mut tx = pool.begin().await.expect("action");
            sqlx::query("SET LOCAL lock_timeout = '100ms'")
                .execute(&mut *tx)
                .await
                .expect("timeout");
            let failed = sqlx::query(action)
                .bind(ORG)
                .bind(APP)
                .bind(USER)
                .execute(&mut *tx)
                .await
                .expect_err("the sweep times out");
            assert_eq!(
                failed.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref(),
                Some("55P03"),
                "{action}"
            );
            tx.rollback().await.expect("rollback");
        }
        holder.rollback().await.expect("release");
    }
    // Nothing of either action survived: the account, its sessions, every
    // delegated row and the event log are as they were.
    load_session(&pool, &session.token).await.expect("the session is still live");
    let account: String = sqlx::query_scalar("SELECT state FROM accounts WHERE user_id = $1")
        .bind(USER)
        .fetch_one(&pool)
        .await
        .expect("account");
    assert_eq!(account, "Active");
    assert_eq!(grant_state(&pool, held.here.grant_id).await.0, "Granted");
    assert_eq!(grant_state(&pool, held.there.grant_id).await.0, "Granted");
    assert_eq!(event_count(&pool).await, events_before);

    // A prelocked session keeps the existing NOWAIT refusal, before any sweep.
    let mut holder = pool.begin().await.expect("holder");
    sqlx::query("SELECT 1 FROM sessions WHERE user_id = $1 AND state = 'Issued' FOR UPDATE")
        .bind(USER)
        .execute(&mut *holder)
        .await
        .expect("hold sessions");
    let started = std::time::Instant::now();
    let refused = revoke_user_sessions(&pool, scope(0), USER).await.expect_err("busy session");
    assert!(started.elapsed() < Duration::from_secs(2), "NOWAIT never waits");
    assert_matches!(
        refused,
        strongroom_core::auth::account_control::AccountControlError::Core(Error::Db(ref db))
            if db.as_database_error().and_then(sqlx::error::DatabaseError::code).as_deref() == Some("55P03")
    );
    holder.rollback().await.expect("release");
    assert_eq!(grant_state(&pool, held.here.grant_id).await.0, "Granted");
    cleanup(&pool, &schema).await;
}

async fn event_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events").fetch_one(pool).await.expect("events")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn code_creation_and_exchange_racing_sign_out_everywhere() {
    let (pool, schema) = seeded_database("dlg_signout_race").await;
    let client_id = client(&pool).await;
    for _ in 0..5 {
        let session = issue(&pool).await;
        let code = mint_code(&pool, &session.token, client_id).await;
        let (exchanged, _) = tokio::join!(exchange(&pool, redeem(client_id, &code)), async {
            revoke_user_sessions(&pool, scope(0), USER).await.ok()
        });
        // Whichever committed first, nothing of this member stays live.
        if let Exchange::Issued(grant) = exchanged {
            let signed_out: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM sessions WHERE user_id = $1 AND state = 'Issued'",
            )
            .bind(USER)
            .fetch_one(&pool)
            .await
            .expect("sessions");
            if signed_out == 0 {
                assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Revoked");
            }
        }
        // Sign out for good before the next round, so no grant survives it.
        revoke_user_sessions(&pool, scope(0), USER).await.expect("sign out");
        let live: i64 =
            sqlx::query_scalar("SELECT count(*) FROM delegated_grants WHERE state = 'Granted'")
                .fetch_one(&pool)
                .await
                .expect("live grants");
        assert_eq!(live, 0);
    }
    cleanup(&pool, &schema).await;
}

async fn sweep_all(pool: &PgPool) -> PruneReport {
    prune(pool, RetentionConfig::default(), &DelegationRetention::new([(APP, &policy())]), 100)
        .await
        .expect("prune")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn retirement_denies_at_once_and_the_sweep_ends_grants_and_codes() {
    let (pool, schema) = seeded_database("dlg_retire").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let codes_only = register_in(&pool, scope(0), "Codes only").await;
    let grants = [
        mint_grant(&pool, &session.token, client_id).await,
        mint_grant(&pool, &session.token, client_id).await,
    ];
    let pending = mint_code(&pool, &session.token, client_id).await;
    let _lonely = mint_code(&pool, &session.token, codes_only).await;

    assert_eq!(
        retire_client(&pool, scope(0), client_id).await.expect("retire"),
        Retirement::Retired
    );
    assert_eq!(
        retire_client(&pool, scope(0), client_id).await.expect("again"),
        Retirement::AlreadyRetired
    );
    assert_eq!(
        retire_client(&pool, other_scope(), codes_only).await.expect("foreign"),
        Retirement::NotFound
    );
    assert_eq!(
        retire_client(&pool, scope(0), codes_only).await.expect("retire"),
        Retirement::Retired
    );
    // The marker alone denies everything at once; the sweep has not run yet.
    for grant in &grants {
        assert!(!live(&pool, scope(0), &grant.access_token.expose()).await);
        assert_eq!(grant_state(&pool, grant.grant_id).await.0, "Granted");
    }
    assert_matches!(
        refresh(&pool, refresh_request(client_id, &grants[0].refresh_token.expose())).await,
        Refresh::InvalidGrant
    );
    assert_matches!(exchange(&pool, redeem(client_id, &pending)).await, Exchange::InvalidGrant);
    assert_matches!(
        issue_code(&pool, scope(0), &policy(), code_request(&session.token, client_id))
            .await
            .expect("code"),
        CodeIssue::InvalidClient
    );
    assert!(find_client(&pool, scope(0), client_id).await.expect("lookup").is_none());

    // The marker committed and the "crash" came: the next pass resumes. Two
    // workers at once revoke each grant once.
    let (a, b) = tokio::join!(sweep_all(&pool), sweep_all(&pool));
    assert_eq!(a.retired_grants + b.retired_grants, 2);
    assert_eq!(a.retired_codes + b.retired_codes, 2, "the client with only codes too");
    for grant in &grants {
        assert_eq!(
            grant_state(&pool, grant.grant_id).await,
            ("Revoked".to_owned(), Some("client_retired".to_owned()))
        );
    }
    let pending_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM delegated_codes WHERE consumed_at IS NULL AND invalidated_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .expect("codes");
    assert_eq!(pending_left, 0);
    let again = sweep_all(&pool).await;
    assert_eq!((again.retired_grants, again.retired_codes), (0, 0), "idempotent");
    let events = delegation_events(&pool).await;
    assert_eq!(events.iter().filter(|(kind, ..)| kind == "DelegationClientRetire").count(), 2);
    assert_eq!(events.iter().filter(|(kind, ..)| kind == "DelegationRevoke").count(), 2);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn prune_keeps_what_is_referenced_and_defers_what_is_locked() {
    let (pool, schema) = seeded_database("dlg_prune").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let replayable = mint_code(&pool, &session.token, client_id).await;
    let revoked = issued(exchange(&pool, redeem(client_id, &replayable)).await);
    let idle = mint_grant(&pool, &session.token, client_id).await;
    let refreshing = mint_grant(&pool, &session.token, client_id).await;
    refreshed(refresh(&pool, refresh_request(client_id, &refreshing.refresh_token.expose())).await);
    // Revoked long ago, but its code is still retained as replay evidence.
    sqlx::query(
        "UPDATE delegated_grants SET state = 'Revoked', revoke_reason = 'member',
             revoked_at = clock_timestamp() - interval '31 days' WHERE id = $1",
    )
    .bind(revoked.grant_id)
    .execute(&pool)
    .await
    .expect("revoke long ago");
    // An idle, uncapped grant whose refresh window lapsed 31 days ago.
    sqlx::query(
        "UPDATE delegated_grants SET access_expires_at = clock_timestamp() - interval '32 days',
             refresh_expires_at = clock_timestamp() - interval '31 days' WHERE id = $1",
    )
    .bind(idle.grant_id)
    .execute(&pool)
    .await
    .expect("lapse");
    // The refreshing grant's spent token, spent 31 days ago.
    sqlx::query(
        "UPDATE delegated_refresh_tokens SET spent_at = clock_timestamp() - interval '31 days'
         WHERE grant_id = $1 AND spent_at IS NOT NULL",
    )
    .bind(refreshing.grant_id)
    .execute(&pool)
    .await
    .expect("old spent token");
    let swept = sweep_all(&pool).await;
    assert_eq!((swept.grants, swept.refresh_tokens, swept.codes), (0, 1, 0));
    assert_eq!(swept.clients, 0, "a client with referencing rows stays");
    // Every code expires past the retention: the grants lose their evidence.
    sqlx::query("UPDATE delegated_codes SET expires_at = clock_timestamp() - interval '31 days'")
        .execute(&pool)
        .await
        .expect("age codes");
    let swept = sweep_all(&pool).await;
    assert_eq!((swept.codes, swept.grants), (3, 2), "codes, then the revoked and the idle grant");
    assert_eq!(grant_state(&pool, refreshing.grant_id).await.0, "Granted");
    assert!(swept.drained(100));

    // A row another transaction holds is deferred, never reported absent.
    let personal = create_personal_token(
        &pool,
        scope(0),
        &policy(),
        PersonalTokenRequest {
            session: &session.token,
            name: "Old",
            resource: RESOURCE,
            scope: "read",
        },
    )
    .await
    .expect("personal token");
    let PersonalTokenIssue::Issued(personal) = personal else { panic!("personal token") };
    sqlx::query(
        "UPDATE personal_access_tokens SET expires_at = clock_timestamp() - interval '31 days'",
    )
    .execute(&pool)
    .await
    .expect("expire long ago");
    let mut holder = pool.begin().await.expect("holder");
    sqlx::query("SELECT 1 FROM personal_access_tokens WHERE id = $1 FOR UPDATE")
        .bind(personal.token_id)
        .execute(&mut *holder)
        .await
        .expect("hold");
    let swept = sweep_all(&pool).await;
    assert_eq!(swept.personal_tokens, 0);
    assert!(swept.deferred > 0 && !swept.drained(100), "{swept:?}");
    holder.rollback().await.expect("release");
    let swept = sweep_all(&pool).await;
    assert_eq!((swept.personal_tokens, swept.deferred), (1, 0));

    // A disconnect receipt past the retention, and an idle provisional client.
    disconnect(
        &pool,
        scope(0),
        DisconnectRequest { operation_id: operation_at(0), user_id: USER, client_id },
    )
    .await
    .expect("disconnect");
    sqlx::query("UPDATE delegated_disconnects SET at = clock_timestamp() - interval '31 days'")
        .execute(&pool)
        .await
        .expect("old receipt");
    let spam = register_in(&pool, scope(0), "Spam").await;
    sqlx::query(
        "UPDATE delegated_clients SET created_at = now() - interval '25 hours',
             last_activity_at = now() - interval '25 hours' WHERE id = $1",
    )
    .bind(spam)
    .execute(&pool)
    .await
    .expect("idle spam");
    let swept = sweep_all(&pool).await;
    assert_eq!((swept.disconnects, swept.clients), (1, 1));
    assert!(find_client(&pool, scope(0), spam).await.expect("spam").is_none());
    assert!(find_client(&pool, scope(0), client_id).await.expect("kept").is_some());
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_replay_racing_prune_is_a_no_op_or_a_revocation() {
    let (pool, schema) = seeded_database("dlg_replay_prune").await;
    let session = issue(&pool).await;
    let client_id = client(&pool).await;
    let code = mint_code(&pool, &session.token, client_id).await;
    let grant = issued(exchange(&pool, redeem(client_id, &code)).await);
    sqlx::query(
        "UPDATE delegated_grants SET state = 'Revoked', revoke_reason = 'member',
             revoked_at = clock_timestamp() - interval '31 days' WHERE id = $1",
    )
    .bind(grant.grant_id)
    .execute(&pool)
    .await
    .expect("revoke long ago");
    sqlx::query("UPDATE delegated_codes SET expires_at = clock_timestamp() - interval '31 days'")
        .execute(&pool)
        .await
        .expect("age the code");
    let (replayed, swept) =
        tokio::join!(exchange(&pool, redeem(client_id, &code)), sweep_all(&pool));
    assert_matches!(replayed, Exchange::InvalidGrant);
    assert!(swept.grants <= 1 && swept.codes <= 1);
    // A retained consumed code whose grant is gone takes the replay branch as a no-op.
    let orphan = mint_code(&pool, &session.token, client_id).await;
    let orphaned = issued(exchange(&pool, redeem(client_id, &orphan)).await);
    sqlx::query("DELETE FROM delegated_grants WHERE id = $1")
        .bind(orphaned.grant_id)
        .execute(&pool)
        .await
        .expect("prune the grant under its code");
    assert_matches!(exchange(&pool, redeem(client_id, &orphan)).await, Exchange::InvalidGrant);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn delegation_upgrade_from_012_keeps_sessions_resolving() {
    let (pool, schema) = database("dlg_upgrade").await;
    genuine_version(&pool, &schema, 12).await;
    seed(&pool).await;
    let (credential, identity) = seeded_binding(&pool).await;
    let token = preexisting_bound_session(&pool, USER, identity, credential).await;
    assert_eq!(
        migrations::run(&pool, &schema).await.expect("upgrade"),
        MigrationOutcome::Upgraded { from: 12, to: migrations::LATEST_VERSION }
    );
    let digest = token.digest();
    let digest = &digest.as_bytes()[..];
    let context: (Uuid, Uuid) =
        sqlx::query_as("SELECT session_id, user_id FROM session_context($1, 0)")
            .bind(digest)
            .fetch_one(&pool)
            .await
            .expect("session_context keeps its signature");
    let binding: (Uuid, Uuid, Uuid, Uuid, Uuid) = sqlx::query_as(
        "SELECT session_id, user_id, credential_id, identity_id, family_id
         FROM delegation_session_binding($1, 0)",
    )
    .bind(digest)
    .fetch_one(&pool)
    .await
    .expect("binding");
    assert_eq!(
        (binding.0, binding.1, binding.2, binding.3),
        (context.0, USER, credential, identity)
    );
    // The new functions are not executable by PUBLIC; the replaced ones stay private.
    for signature in [
        "delegation_session_binding(bytea,bigint)",
        "revoke_user_delegated_grants(uuid,uuid,text)",
        "exchange_delegation_code(uuid,uuid,bytea,uuid,text,text,text[],text[],bigint,bytea,bytea,bigint,bigint)",
        "suspend_account(uuid,uuid,uuid)",
        "change_password(bytea,bytea,uuid,uuid,uuid,text,bigint,bigint,bigint)",
        "replace_provisioned_password(uuid,uuid,text,text,text)",
    ] {
        assert!(!publicly_executable(&pool, signature).await, "{signature}");
    }
    // A delegation works on the upgraded schema with the pre-upgrade session.
    let client_id = client(&pool).await;
    mint_grant(&pool, &token, client_id).await;
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn receipts_sharing_an_operation_id_are_pruned_by_their_whole_key() {
    let (pool, schema) = seeded_database("dlg_receipt_keys").await;
    grant_other_app(&pool).await;
    let operation = operation_at(0);
    for app in [APP, OTHER_APP] {
        sqlx::query(
            "INSERT INTO delegated_disconnects (org_id, app_id, operation_id, user_id, client_id, revoked_grants, at)
             VALUES ($1, $2, $3, $4, gen_random_uuid(), 0, clock_timestamp() - interval '31 days')",
        )
        .bind(ORG)
        .bind(app)
        .bind(operation)
        .bind(USER)
        .execute(&pool)
        .await
        .expect("receipt");
    }
    // Another transaction holds the other app's receipt: a one-row sweep must
    // skip it, not wait on it, and must not delete it through the shared id.
    let mut holder = pool.begin().await.expect("holder");
    sqlx::query("SELECT 1 FROM delegated_disconnects WHERE app_id = $1 FOR UPDATE")
        .bind(OTHER_APP)
        .execute(&mut *holder)
        .await
        .expect("hold");
    let swept =
        prune(&pool, RetentionConfig::default(), &DelegationRetention::new([(APP, &policy())]), 1)
            .await
            .expect("prune");
    assert_eq!(swept.disconnects, 1);
    let left: Vec<Uuid> = sqlx::query_scalar("SELECT app_id FROM delegated_disconnects")
        .fetch_all(&pool)
        .await
        .expect("left");
    assert_eq!(left, [OTHER_APP], "the locked receipt stays, the other is gone");
    holder.rollback().await.expect("release");
    cleanup(&pool, &schema).await;
}

const DOCUMENT_URL: &str = "https://app.example.test/oauth/client.json";

async fn admit(
    pool: &PgPool,
    policy: &DelegationConfig,
    url: &str,
    redirects: &[&str],
) -> Admission {
    let redirects: Vec<String> = redirects.iter().map(|&uri| uri.to_owned()).collect();
    admit_metadata_client(pool, scope(0), policy, url, "Example", &redirects).await.expect("admit")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn a_metadata_document_names_one_client_that_follows_its_document() {
    let (pool, schema) = seeded_database("dlg_cimd").await;
    let closed = policy();
    let open = DelegationConfig { client_id_metadata_documents: true, ..policy() };

    // Off unless the namespace asks for it, and nothing is written.
    assert_eq!(admit(&pool, &closed, DOCUMENT_URL, &[REDIRECT]).await, Admission::Closed);
    assert_eq!(metadata_client(&pool, scope(0), DOCUMENT_URL).await.expect("lookup"), None);

    let Admission::Admitted(client_id) = admit(&pool, &open, DOCUMENT_URL, &[REDIRECT]).await
    else {
        panic!("a first document is admitted");
    };
    let stored = find_client(&pool, scope(0), client_id).await.expect("client").expect("stored");
    assert_eq!(stored.origin, ClientOrigin::MetadataDocument);
    assert_eq!(stored.redirect_uris, [REDIRECT]);
    assert_eq!(
        metadata_client(&pool, scope(0), DOCUMENT_URL).await.expect("lookup"),
        Some(client_id)
    );
    // Another app of the org does not know the URL.
    assert_eq!(metadata_client(&pool, other_scope(), DOCUMENT_URL).await.expect("lookup"), None);

    // The same URL is the same client, and a changed document changes it.
    let moved = "https://app.example.test/callback";
    assert_eq!(
        admit(&pool, &open, DOCUMENT_URL, &[REDIRECT, moved]).await,
        Admission::Admitted(client_id)
    );
    let stored = find_client(&pool, scope(0), client_id).await.expect("client").expect("stored");
    assert_eq!(stored.redirect_uris, [REDIRECT, moved]);
    let registered = delegation_events(&pool)
        .await
        .into_iter()
        .filter(|(event, ..)| event == "DelegationClientRegister")
        .count();
    assert_eq!(registered, 1, "one client, one registration");

    // It is a client like any other from here on.
    let session = issue(&pool).await;
    let grant = mint_grant(&pool, &session.token, client_id).await;
    assert_eq!(grant.client_id, client_id);

    // Rules the shared code refuses never reach the database.
    for (url, redirects) in [
        ("http://app.example.test/client.json", vec![REDIRECT]),
        ("https://app.example.test/client.json?v=1", vec![REDIRECT]),
        (DOCUMENT_URL, vec![]),
        (DOCUMENT_URL, vec!["http://app.example.test/cb"]),
    ] {
        let redirects: Vec<String> = redirects.into_iter().map(str::to_owned).collect();
        assert!(matches!(
            admit_metadata_client(&pool, scope(0), &open, url, "Example", &redirects).await,
            Err(DelegationError::InvalidRequest)
        ));
    }

    // Retiring the client keeps its URL out.
    assert_eq!(
        retire_client(&pool, scope(0), client_id).await.expect("retire"),
        Retirement::Retired
    );
    assert_eq!(admit(&pool, &open, DOCUMENT_URL, &[REDIRECT]).await, Admission::Retired);
    assert_eq!(find_client(&pool, scope(0), client_id).await.expect("client"), None);
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn metadata_document_clients_have_a_budget_of_their_own() {
    let (pool, schema) = seeded_database("dlg_cimd_caps").await;
    let tight = DelegationConfig {
        client_id_metadata_documents: true,
        max_provisional_clients: 2,
        max_dynamic_clients: 2,
        ..policy()
    };
    for n in 0..2 {
        let url = format!("https://app{n}.example.test/client.json");
        assert!(matches!(admit(&pool, &tight, &url, &[REDIRECT]).await, Admission::Admitted(_)));
    }
    let third = "https://app2.example.test/client.json";
    assert_eq!(admit(&pool, &tight, third, &[REDIRECT]).await, Admission::QuotaExceeded);
    // A known URL is not a new client: it is admitted with the budget full.
    let first = "https://app0.example.test/client.json";
    assert!(matches!(admit(&pool, &tight, first, &[REDIRECT]).await, Admission::Admitted(_)));
    // Dynamic registration draws on its own count.
    let dynamic = register_client(
        &pool,
        scope(0),
        &tight,
        ClientOrigin::Dynamic,
        "Dynamic",
        &[REDIRECT.to_owned()],
    )
    .await
    .expect("register");
    assert!(matches!(dynamic, Registration::Registered(_)));
    cleanup(&pool, &schema).await;
}
