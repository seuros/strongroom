use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::authorize::{self, Decision, LocalError, ResponseMode, ValidatedAuthorization};
use super::transaction::{
    self, AuthorizationTransaction, MemoryTransactionStore, TransactionId, TransactionStore,
};
use super::*;
use crate::client::fake::{Scripted, client};
use crate::client::{Approval, CheckRefusal, ServiceError};

const ISSUER: &str = "https://rog.usaid.com";
const RESOURCE: &str = "https://rog.usaid.com/mcp";
const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLIENT: &str = "0193a0b0-0000-7000-8000-000000000001";

fn config() -> OAuthConfig {
    OAuthConfig::new(ISSUER, [RESOURCE.to_owned()], ["mcp".to_owned(), "read".to_owned()])
        .expect("config")
}

fn approval() -> Approval {
    Approval {
        redirect_uri: REDIRECT.into(),
        client_name: "Claude".into(),
        client_origin: "dynamic".into(),
    }
}

fn query(extra: &str) -> String {
    format!(
        "response_type=code&client_id={CLIENT}&redirect_uri={}&code_challenge={CHALLENGE}\
         &code_challenge_method=S256&scope=mcp&state=xyz{extra}",
        url::form_urlencoded::byte_serialize(REDIRECT.as_bytes()).collect::<String>()
    )
}

#[test]
fn configuration_is_canonical_and_documents_follow_it() {
    for (issuer, resources, error) in [
        ("http://rog.usaid.com", vec![RESOURCE], ConfigError::Issuer),
        (ISSUER, vec![], ConfigError::Resources),
        (ISSUER, vec!["https://ROG.usaid.com/mcp"], ConfigError::Resources),
        (ISSUER, vec![RESOURCE, RESOURCE], ConfigError::Resources),
    ] {
        let resources = resources.into_iter().map(str::to_owned);
        assert_eq!(OAuthConfig::new(issuer, resources, []).err(), Some(error));
    }
    let config = config();
    let server = config.authorization_server_metadata();
    assert_eq!(server["issuer"], ISSUER);
    assert_eq!(server["authorization_endpoint"], "https://rog.usaid.com/oauth/authorize");
    assert_eq!(server["token_endpoint"], "https://rog.usaid.com/oauth/token");
    assert_eq!(server["registration_endpoint"], "https://rog.usaid.com/oauth/register");
    assert_eq!(server["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(server["token_endpoint_auth_methods_supported"], json!(["none"]));
    assert_eq!(server["grant_types_supported"], json!(["authorization_code", "refresh_token"]));
    assert_eq!(server["response_types_supported"], json!(["code"]));
    assert_eq!(server["response_modes_supported"], json!(["query", "fragment"]));
    assert_eq!(server["authorization_response_iss_parameter_supported"], true);
    // Advertised only when the application says Strongroom accepts them.
    assert!(server.get("client_id_metadata_document_supported").is_none());
    let advertising = config.clone().with_client_id_metadata_documents();
    assert_eq!(
        advertising.authorization_server_metadata()["client_id_metadata_document_supported"],
        true
    );
    let resource = config.protected_resource_metadata(RESOURCE).expect("listed");
    assert_eq!(resource["resource"], RESOURCE);
    assert_eq!(resource["authorization_servers"], json!([ISSUER]));
    assert_eq!(resource["bearer_methods_supported"], json!(["header"]));
    assert_eq!(resource["scopes_supported"], json!(["mcp", "read"]));
    assert!(config.protected_resource_metadata("https://other.test").is_none());
    assert_eq!(
        OAuthConfig::protected_resource_metadata_path(RESOURCE),
        "/.well-known/oauth-protected-resource/mcp"
    );
    assert_eq!(
        OAuthConfig::resource_metadata_url(RESOURCE),
        "https://rog.usaid.com/.well-known/oauth-protected-resource/mcp"
    );
    assert_eq!(
        OAuthConfig::protected_resource_metadata_path("https://rog.usaid.com"),
        PROTECTED_RESOURCE_METADATA_PATH
    );
}

#[test]
fn metadata_location_keeps_the_origin_and_encoded_path_only() {
    assert_eq!(
        OAuthConfig::resource_metadata_url("https://example.org:8080/a%20b?q=1#fragment"),
        "https://example.org:8080/.well-known/oauth-protected-resource/a%20b"
    );
    assert_eq!(
        OAuthConfig::resource_metadata_url("https://example.org/"),
        "https://example.org/.well-known/oauth-protected-resource"
    );
    assert_eq!(OAuthConfig::resource_metadata_url("invalid"), PROTECTED_RESOURCE_METADATA_PATH);
}

#[test]
fn registration_requires_explicit_none_and_valid_redirects() {
    let ok = registration::validate(
        json!({"token_endpoint_auth_method": "none", "redirect_uris": [REDIRECT],
               "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
               "client_name": "Claude"})
        .to_string()
        .as_bytes(),
    )
    .expect("valid");
    assert_eq!(
        (ok.client_name.as_str(), ok.redirect_uris.as_slice()),
        ("Claude", &[REDIRECT.to_owned()][..])
    );
    let unnamed = registration::validate(
        json!({"token_endpoint_auth_method": "none", "redirect_uris": ["http://127.0.0.1/cb"]})
            .to_string()
            .as_bytes(),
    )
    .expect("unnamed");
    assert_eq!(unnamed.client_name, "127.0.0.1");
    // A native app's private-use scheme (RFC 8252 §7.1); it names no host.
    let native = registration::validate(
        json!({"token_endpoint_auth_method": "none", "redirect_uris": ["com.example.app:/cb"]})
            .to_string()
            .as_bytes(),
    )
    .expect("native");
    assert_eq!(native.redirect_uris, ["com.example.app:/cb"]);
    assert_eq!(native.client_name, "Unnamed client");
    for (body, error) in [
        (json!({"redirect_uris": [REDIRECT]}), "invalid_client_metadata"),
        (
            json!({"token_endpoint_auth_method": "client_secret_basic", "redirect_uris": [REDIRECT]}),
            "invalid_client_metadata",
        ),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": [REDIRECT], "grant_types": ["client_credentials"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": [REDIRECT], "response_types": ["token"]}),
            "invalid_client_metadata",
        ),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": [REDIRECT], "client_name": ""}),
            "invalid_client_metadata",
        ),
        (json!({"token_endpoint_auth_method": "none"}), "invalid_redirect_uri"),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": []}),
            "invalid_redirect_uri",
        ),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": ["http://evil.test/cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": ["https://a.test/cb?code=1"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": ["com.example.app://cb"]}),
            "invalid_redirect_uri",
        ),
        (
            json!({"token_endpoint_auth_method": "none", "redirect_uris": ["myapp:/cb"]}),
            "invalid_redirect_uri",
        ),
        (json!([]), "invalid_client_metadata"),
    ] {
        let refused = registration::validate(body.to_string().as_bytes()).expect_err("refused");
        assert_eq!((refused.status, refused.error), (400, error), "{body}");
    }
}

#[test]
fn response_mode_is_query_or_fragment_and_anything_else_is_refused() {
    assert_eq!(authorize::parse(&query("")).expect("parsed").response_mode, ResponseMode::Query);
    for (extra, mode) in [
        ("&response_mode=query", ResponseMode::Query),
        ("&response_mode=fragment", ResponseMode::Fragment),
    ] {
        let parsed = authorize::parse(&query(extra)).expect("parsed");
        assert_eq!((parsed.response_mode, parsed.problem), (mode, None), "{extra}");
    }
    // Unsupported, empty or repeated: refused, and the refusal goes back in the query.
    for extra in [
        "&response_mode=form_post",
        "&response_mode=FRAGMENT",
        "&response_mode=",
        "&response_mode=fragment&response_mode=fragment",
    ] {
        let parsed = authorize::parse(&query(extra)).expect("parsed");
        assert_eq!(
            (parsed.response_mode, parsed.problem),
            (ResponseMode::Query, Some("invalid_request")),
            "{extra}"
        );
    }
    assert_eq!(ResponseMode::default(), ResponseMode::Query);
    assert_eq!(ResponseMode::from_param("fragment").map(ResponseMode::as_str), Some("fragment"));
    assert!(
        ResponseMode::SUPPORTED.iter().all(|mode| {
            ResponseMode::from_param(mode).map(ResponseMode::as_str) == Some(*mode)
        })
    );
}

#[test]
fn fragment_mode_puts_every_redirect_back_in_the_fragment() {
    let config = config();
    let issuer = "iss=https%3A%2F%2Frog.usaid.com";
    let fragment = authorize::parse(&query("&response_mode=fragment")).expect("parsed");
    let Decision::Consent(consent) = authorize::decide(&config, &fragment, Ok(Ok(approval())))
    else {
        panic!("consent");
    };
    assert_eq!(consent.response_mode, ResponseMode::Fragment);
    // An error redirect from Strongroom's refusal, and one found here.
    let refused = refusal("invalid_target", "unlisted_resource", Some(REDIRECT));
    assert_eq!(
        authorize::decide(&config, &fragment, Ok(Err(refused))),
        Decision::Redirect(format!("{REDIRECT}#error=invalid_target&state=xyz&{issuer}"))
    );
    let plain = authorize::parse(&query("&response_mode=fragment").replace("S256", "plain"))
        .expect("parsed");
    assert_eq!(
        authorize::decide(&config, &plain, Ok(Ok(approval()))),
        Decision::Redirect(format!("{REDIRECT}#error=invalid_request&state=xyz&{issuer}"))
    );
    // The redirect URI's own query stays; the parameters go in the fragment.
    assert_eq!(
        authorize::redirect_back(
            "com.example.app:/cb?a=1",
            ResponseMode::Fragment,
            &[("code", "c")],
            Some("s t"),
            ISSUER
        ),
        format!("com.example.app:/cb?a=1#code=c&state=s+t&{issuer}")
    );
    // An unsupported mode is refused in the query, the one mode certain to work.
    let unsupported = authorize::parse(&query("&response_mode=form_post")).expect("parsed");
    assert_eq!(
        authorize::decide(&config, &unsupported, Ok(Ok(approval()))),
        Decision::Redirect(format!("{REDIRECT}?error=invalid_request&state=xyz&{issuer}"))
    );
}

#[tokio::test]
async fn fragment_mode_survives_the_transaction_to_approval_and_denial() {
    let fake = Scripted::default();
    fake.answer(201, &json!({"code": "sra1_CODE", "expires_at": "2026-12-04T15:00:00Z"}))
        .answer(400, &json!({"error": "invalid_target"}));
    let client = client(fake);
    let config = config();
    let request = ValidatedAuthorization { response_mode: ResponseMode::Fragment, ..validated() };
    let transaction =
        AuthorizationTransaction::new(request, "b", transaction::DEFAULT_TTL).expect("tx");
    let issuer = "iss=https%3A%2F%2Frog.usaid.com";
    assert_eq!(
        transaction::approve(&client, &config, &transaction, "sr1_SESSION", None).await,
        Ok(format!("{REDIRECT}#code=sra1_CODE&state=xyz&{issuer}"))
    );
    assert_eq!(
        transaction::approve(&client, &config, &transaction, "sr1_SESSION", None).await,
        Ok(format!("{REDIRECT}#error=invalid_target&state=xyz&{issuer}"))
    );
    assert_eq!(
        transaction::deny(&config, &transaction),
        format!("{REDIRECT}#error=access_denied&state=xyz&{issuer}")
    );
}

#[test]
fn authorization_parsing_never_trusts_a_missing_or_repeated_client_or_redirect() {
    assert_eq!(authorize::parse("response_type=code"), Err(LocalError::MissingClient));
    assert_eq!(
        authorize::parse(&format!("client_id={CLIENT}")),
        Err(LocalError::MissingRedirectUri)
    );
    assert_eq!(
        authorize::parse(&query(&format!("&client_id={CLIENT}"))),
        Err(LocalError::MissingClient)
    );
    assert_eq!(
        authorize::parse(&query("&redirect_uri=https%3A%2F%2Fa.test%2Fcb")),
        Err(LocalError::MissingRedirectUri)
    );
    let parsed = authorize::parse(&query("")).expect("parsed");
    assert_eq!((parsed.problem, parsed.state.as_deref()), (None, Some("xyz")));
    for (extra, problem) in [
        ("&scope=read", "invalid_request"),
        ("&state=again", "invalid_request"),
        ("&resource=https%3A%2F%2Fa.test&resource=https%3A%2F%2Fb.test", "invalid_target"),
    ] {
        assert_eq!(
            authorize::parse(&query(extra)).expect("parsed").problem,
            Some(problem),
            "{extra}"
        );
    }
    for (from, to, problem) in [
        ("response_type=code", "response_type=token", "unsupported_response_type"),
        ("response_type=code&", "", "invalid_request"),
        ("code_challenge_method=S256", "code_challenge_method=plain", "invalid_request"),
        ("&code_challenge_method=S256", "", "invalid_request"),
        (CHALLENGE, "short", "invalid_request"),
        ("scope=mcp", "scope=mcp%20%20read", "invalid_scope"),
    ] {
        let parsed = authorize::parse(&query("").replacen(from, to, 1)).expect("parsed");
        assert_eq!(parsed.problem, Some(problem), "{from} -> {to}");
    }
}

#[test]
fn decisions_redirect_only_once_strongroom_vouched_for_client_and_redirect() {
    let config = config();
    let parsed = authorize::parse(&query("")).expect("parsed");
    let Decision::Consent(consent) = authorize::decide(&config, &parsed, Ok(Ok(approval()))) else {
        panic!("consent");
    };
    assert_eq!((consent.resource.as_str(), consent.state.as_deref()), (RESOURCE, Some("xyz")));
    // No validated URI: a local page, whatever the reason, whatever was submitted.
    for (reason, local) in [
        ("unknown_client", LocalError::UnknownClient),
        ("redirect_mismatch", LocalError::RedirectMismatch),
        ("several_resources", LocalError::InvalidRequest),
        ("unlisted_resource", LocalError::InvalidRequest),
    ] {
        let refused = refusal("invalid_request", reason, None);
        assert_eq!(authorize::decide(&config, &parsed, Ok(Err(refused))), Decision::Local(local));
    }
    assert_eq!(
        authorize::decide(
            &config,
            &parsed,
            Err(ServiceError::Busy { retry_after: Duration::ZERO })
        ),
        Decision::Local(LocalError::Unavailable)
    );
    // A redirect goes to the URI Strongroom validated, never the submitted one.
    let validated_uri = "http://127.0.0.1:5000/cb";
    let forged = authorize::parse(&query("").replace(
        &url::form_urlencoded::byte_serialize(REDIRECT.as_bytes()).collect::<String>(),
        "https%3A%2F%2Fevil.test%2Fcb",
    ))
    .expect("parsed");
    let refused = refusal("invalid_target", "unlisted_resource", Some(validated_uri));
    let Decision::Redirect(location) = authorize::decide(&config, &forged, Ok(Err(refused))) else {
        panic!("redirect");
    };
    assert_eq!(
        location,
        format!("{validated_uri}?error=invalid_target&state=xyz&iss=https%3A%2F%2Frog.usaid.com")
    );
    // A local problem waits for Strongroom's word on the client, then uses its URI.
    let plain = authorize::parse(&query("").replace("S256", "plain")).expect("parsed");
    let Decision::Redirect(location) = authorize::decide(&config, &plain, Ok(Ok(approval())))
    else {
        panic!("redirect");
    };
    assert!(location.starts_with(&format!("{REDIRECT}?error=invalid_request&state=xyz&iss=")));
    let unknown = refusal("invalid_request", "unknown_client", None);
    assert_eq!(
        authorize::decide(&config, &plain, Ok(Err(unknown))),
        Decision::Local(LocalError::UnknownClient)
    );
    assert_eq!(
        authorize::redirect_back(
            "http://127.0.0.1:5000/cb?a=1",
            ResponseMode::Query,
            &[("code", "c")],
            None,
            ISSUER
        ),
        "http://127.0.0.1:5000/cb?a=1&code=c&iss=https%3A%2F%2Frog.usaid.com"
    );
    let shown = format!("{:?}", Decision::Redirect(format!("{REDIRECT}?code=sra1_SECRET")));
    assert_eq!(shown, "Redirect(<redacted>)");
}

fn refusal(error: &str, reason: &str, redirect_uri: Option<&str>) -> CheckRefusal {
    CheckRefusal {
        error: error.into(),
        reason: Some(reason.into()),
        redirect_uri: redirect_uri.map(str::to_owned),
    }
}

#[test]
fn each_resource_allows_only_its_own_scopes() {
    const FILES: &str = "https://rog.usaid.com/files";
    let config = OAuthConfig::new(
        ISSUER,
        [RESOURCE.to_owned(), FILES.to_owned()],
        ["mcp".to_owned(), "files:read".to_owned()],
    )
    .expect("config")
    .with_resource_scopes(RESOURCE, ["mcp".to_owned()])
    .expect("mcp scopes")
    .with_resource_scopes(FILES, ["files:read".to_owned()])
    .expect("files scopes");
    assert_eq!(config.allowed_scopes(FILES), Some(&["files:read".to_owned()][..]));
    assert_eq!(
        config.protected_resource_metadata(FILES).expect("listed")["scopes_supported"],
        json!(["files:read"])
    );
    for (resource, scopes) in [
        ("https://other.test", vec!["mcp"]),
        (RESOURCE, vec!["admin"]),
        (RESOURCE, vec!["mcp", "mcp"]),
    ] {
        let refused =
            config.clone().with_resource_scopes(resource, scopes.into_iter().map(str::to_owned));
        assert_eq!(refused.err(), Some(ConfigError::ResourceScopes));
    }
    let files = format!(
        "&resource={}",
        url::form_urlencoded::byte_serialize(FILES.as_bytes()).collect::<String>()
    );
    // A valid scope, but for the other resource.
    let wrong = authorize::parse(&query(&files)).expect("parsed");
    let Decision::Redirect(location) = authorize::decide(&config, &wrong, Ok(Ok(approval())))
    else {
        panic!("redirect");
    };
    assert!(location.starts_with(&format!("{REDIRECT}?error=invalid_scope&state=xyz")));
    let right = authorize::parse(&query(&files).replace("scope=mcp", "scope=files%3Aread"))
        .expect("parsed");
    let Decision::Consent(consent) = authorize::decide(&config, &right, Ok(Ok(approval()))) else {
        panic!("consent");
    };
    assert_eq!((consent.resource.as_str(), consent.scope.as_str()), (FILES, "files:read"));
    // A single-scope resource defaults to its one scope, whether the client
    // omits `scope` or sends it empty.
    for omitted in
        [query(&files).replace("&scope=mcp", ""), query(&files).replace("scope=mcp", "scope=")]
    {
        let omitted = authorize::parse(&omitted).expect("parsed");
        let Decision::Consent(consent) = authorize::decide(&config, &omitted, Ok(Ok(approval())))
        else {
            panic!("consent");
        };
        assert_eq!(consent.scope, "files:read");
    }
}

#[test]
fn answers_never_show_their_body_or_location_in_debug() {
    let tokens = token::success(
        &serde_json::from_value(json!({
            "grant_id": CLIENT, "access_token": "srd1_SECRET", "access_expires_at": "2026-12-04T15:00:00Z",
            "refresh_token": "srf1_SECRET", "refresh_expires_at": "2026-12-04T15:00:00Z",
            "resource": RESOURCE, "scope": "mcp",
        }))
        .expect("tokens"),
        jiff::Timestamp::now(),
    );
    let redirect = HttpAnswer::redirect(format!("{REDIRECT}?code=sra1_SECRET&state=xyz"));
    for answer in [tokens, redirect] {
        let shown = format!("{answer:?}");
        assert!(!shown.contains("SECRET") && !shown.contains("claude.ai"), "{shown}");
        assert!(shown.contains("status") && shown.contains("body_bytes"), "{shown}");
    }
    assert!(format!("{:?}", HttpAnswer::redirect("x".into())).contains("\"location\""));
    for accepted in [
        &b"application/x-www-form-urlencoded"[..],
        b"Application/X-WWW-Form-Urlencoded; charset=UTF-8",
        b"application/x-www-form-urlencoded;charset=utf-8",
        b"application/x-www-form-urlencoded ; charset=\"utf-8\"",
    ] {
        assert!(token::is_form(&[accepted]), "{}", String::from_utf8_lossy(accepted));
    }
    for refused in [
        &[][..],
        &[&b"application/json"[..]],
        &[b"text/plain"],
        &[b"application/x-www-form-urlencoded", b"application/json"],
        &[b"application/x-www-form-urlencoded", b"application/x-www-form-urlencoded"],
        &[b"application/x-www-form-urlencoded; charset=latin1"],
        &[b"application/x-www-form-urlencoded; charset=utf-8; charset=utf-8"],
        &[b"application/x-www-form-urlencoded; boundary=x"],
        &[b"application/x-www-form-urlencoded;"],
        &[b"application/x-www-form-urlencoded; charset"],
        &[b"application/x-www-form-urlencoded; ch@rset=utf-8"],
        &[b"application/x-www-form-urlencoded-extra"],
        &[b"application /x-www-form-urlencoded"],
        &[b"application/x-www-form-urlencoded\xff"],
        &[b"application/x-www-form-urlencoded\r\n"],
    ] {
        assert!(!token::is_form(refused), "{refused:?}");
    }
}

#[test]
fn an_omitted_scope_gets_the_resources_default_never_its_whole_allowlist() {
    const ADMIN: &str = "https://rog.usaid.com/admin";
    let base = OAuthConfig::new(
        ISSUER,
        [ADMIN.to_owned()],
        ["admin:read".to_owned(), "admin:write".to_owned()],
    )
    .expect("config");
    let admin = format!(
        "&resource={}",
        url::form_urlencoded::byte_serialize(ADMIN.as_bytes()).collect::<String>()
    );
    let omitted = authorize::parse(&query(&admin).replace("&scope=mcp", "")).expect("omitted");
    let empty = authorize::parse(&query(&admin).replace("scope=mcp", "scope=")).expect("empty");
    // Two allowed scopes and no default: neither omission nor empty is a request.
    assert_eq!(base.default_scopes(ADMIN), None);
    for params in [&omitted, &empty] {
        let Decision::Redirect(location) = authorize::decide(&base, params, Ok(Ok(approval())))
        else {
            panic!("redirect");
        };
        assert!(location.starts_with(&format!("{REDIRECT}?error=invalid_scope&state=xyz")));
    }
    // A configured default is what both get, and what the transaction keeps.
    let defaulted = base
        .clone()
        .with_resource_default_scopes(ADMIN, ["admin:read".to_owned()])
        .expect("default");
    for params in [&omitted, &empty] {
        let Decision::Consent(consent) = authorize::decide(&defaulted, params, Ok(Ok(approval())))
        else {
            panic!("consent");
        };
        assert_eq!(consent.scope, "admin:read");
    }
    // A default must be a non-empty part of what the resource allows, and
    // narrowing the allowlist cannot strand it.
    for scopes in [vec![], vec!["mcp"], vec!["admin:read", "admin:read"]] {
        let refused =
            base.clone().with_resource_default_scopes(ADMIN, scopes.into_iter().map(str::to_owned));
        assert_eq!(refused.err(), Some(ConfigError::ResourceScopes));
    }
    assert_eq!(
        defaulted.with_resource_scopes(ADMIN, ["admin:write".to_owned()]).err(),
        Some(ConfigError::ResourceScopes)
    );
    assert!(
        base.with_resource_default_scopes("https://other.test", ["admin:read".to_owned()]).is_err()
    );
}

fn validated() -> ValidatedAuthorization {
    ValidatedAuthorization {
        client_id: CLIENT.into(),
        redirect_uri: REDIRECT.into(),
        resource: RESOURCE.into(),
        code_challenge: CHALLENGE.into(),
        scope: "mcp".into(),
        state: Some("xyz".into()),
        response_mode: ResponseMode::Query,
        client_name: "Claude".into(),
        client_origin: "dynamic".into(),
    }
}

#[tokio::test]
async fn full_store_reclaims_expired_transactions() {
    let store = MemoryTransactionStore::new(1);
    let expired = AuthorizationTransaction::new(validated(), "b", Duration::ZERO).expect("tx");
    store.put(expired).await.expect("first");
    let live =
        AuthorizationTransaction::new(validated(), "b", transaction::DEFAULT_TTL).expect("tx");
    store.put(live).await.expect("expired slot reclaimed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_concurrent_consumers_exactly_one_wins_and_only_its_own_browser() {
    let store = Arc::new(MemoryTransactionStore::default());
    let transaction =
        AuthorizationTransaction::new(validated(), "browser-a", transaction::DEFAULT_TTL)
            .expect("tx");
    let id = transaction.id.clone();
    store.put(transaction).await.expect("put");
    assert!(store.consume(&id, "browser-b").await.is_none(), "another browser gets nothing");
    let racers: Vec<_> = (0..32)
        .map(|_| {
            let (store, id) = (Arc::clone(&store), id.clone());
            tokio::spawn(async move { store.consume(&id, "browser-a").await.is_some() })
        })
        .collect();
    let mut winners = 0;
    for racer in racers {
        winners += usize::from(racer.await.expect("task"));
    }
    assert_eq!(winners, 1);
    let expired =
        AuthorizationTransaction::new(validated(), "browser-a", Duration::ZERO).expect("tx");
    let expired_id = expired.id.clone();
    store.put(expired).await.expect("put");
    assert!(store.consume(&expired_id, "browser-a").await.is_none());
    assert!(!format!("{id:?}").contains(id.as_str()));
    let full = MemoryTransactionStore::new(1);
    full.put(
        AuthorizationTransaction::new(validated(), "b", transaction::DEFAULT_TTL).expect("tx"),
    )
    .await
    .expect("first");
    assert!(
        full.put(
            AuthorizationTransaction::new(validated(), "b", transaction::DEFAULT_TTL).expect("tx")
        )
        .await
        .is_err()
    );
    assert!(store.consume(&TransactionId::from_form("unknown"), "browser-a").await.is_none());
}

#[tokio::test]
async fn approval_sends_the_transactions_fields_and_redirects_with_code_state_and_iss() {
    let fake = Scripted::default();
    fake.answer(201, &json!({"code": "sra1_CODE", "expires_at": "2026-12-04T15:00:00Z"}))
        .answer(401, &json!({"error": "invalid_session"}))
        .answer(400, &json!({"error": "invalid_device"}))
        .answer(400, &json!({"error": "invalid_target"}));
    let client = client(fake);
    let config = config();
    let transaction =
        AuthorizationTransaction::new(validated(), "b", transaction::DEFAULT_TTL).expect("tx");
    let location = transaction::approve(&client, &config, &transaction, "sr1_SESSION", None)
        .await
        .expect("code");
    assert_eq!(
        location,
        format!("{REDIRECT}?code=sra1_CODE&state=xyz&iss=https%3A%2F%2Frog.usaid.com")
    );
    let sent = client.transport().last().2.expect("body");
    assert_eq!(
        sent,
        json!({"session_token": "sr1_SESSION", "client_id": CLIENT, "redirect_uri": REDIRECT,
               "resource": RESOURCE, "code_challenge": CHALLENGE, "approved_scope": "mcp"})
    );
    assert_eq!(
        transaction::approve(&client, &config, &transaction, "sr1_x", None).await,
        Err(transaction::ApprovalError::LoginRequired)
    );
    // A device that is not the member's is the consent page's error: no redirect.
    assert_eq!(
        transaction::approve(&client, &config, &transaction, "sr1_x", Some(uuid::Uuid::max()))
            .await,
        Err(transaction::ApprovalError::InvalidDevice)
    );
    let refused = transaction::approve(&client, &config, &transaction, "sr1_x", None)
        .await
        .expect("redirect");
    assert!(refused.contains("error=invalid_target"));
    assert!(transaction::deny(&config, &transaction).contains("error=access_denied&state=xyz"));
}

#[test]
fn token_requests_parse_strictly() {
    let code = token::parse(
        format!("grant_type=authorization_code&client_id={CLIENT}&code=sra1_C&code_verifier=V&resource={}&resource={}",
                "https%3A%2F%2Fa.test", "https%3A%2F%2Fb.test").as_bytes(),
    )
    .expect("code");
    let token::TokenRequest::AuthorizationCode { resources, redirect_uri, .. } = &code else {
        panic!("code")
    };
    assert_eq!((resources.len(), redirect_uri), (2, &None));
    assert!(!format!("{code:?}").contains("sra1_C"));
    let refresh = token::parse(
        format!("grant_type=refresh_token&client_id={CLIENT}&refresh_token=srf1_R&scope=mcp")
            .as_bytes(),
    )
    .expect("refresh");
    assert!(matches!(refresh, token::TokenRequest::RefreshToken { scope: Some(_), .. }));
    for (body, status, error) in [
        ("client_id=x&code=c&code_verifier=v", 400, "invalid_request"),
        ("grant_type=password&client_id=x", 400, "unsupported_grant_type"),
        ("grant_type=client_credentials", 400, "unsupported_grant_type"),
        ("grant_type=authorization_code&client_id=x&code=c", 400, "invalid_request"),
        (
            "grant_type=authorization_code&client_id=x&code=c&code=d&code_verifier=v",
            400,
            "invalid_request",
        ),
        ("grant_type=authorization_code&code=c&code_verifier=v", 400, "invalid_request"),
        (
            "grant_type=refresh_token&client_id=x&refresh_token=r&client_secret=s",
            401,
            "invalid_client",
        ),
        (
            "grant_type=refresh_token&grant_type=refresh_token&client_id=x&refresh_token=r",
            400,
            "invalid_request",
        ),
    ] {
        let refused = token::parse(body.as_bytes()).expect_err(body);
        assert_eq!((refused.status, refused.error), (status, error), "{body}");
    }
    assert!(token::parse(&[0xff, 0xfe]).is_err());
}

#[test]
fn strongroom_answers_map_to_oauth_errors_that_reveal_no_account_state() {
    let wait = Duration::from_millis(1500);
    for (refused, status, error, retry) in [
        (ServiceError::InvalidGrant, 400, "invalid_grant", None),
        (ServiceError::InvalidTarget { reason: None }, 400, "invalid_target", None),
        (ServiceError::InvalidScope, 400, "invalid_scope", None),
        (ServiceError::InvalidRequest { reason: None }, 400, "invalid_request", None),
        (ServiceError::InvalidClient, 401, "invalid_client", None),
        (
            ServiceError::RetryLater { code: "refresh_too_soon".into(), retry_after: wait },
            503,
            "temporarily_unavailable",
            Some("2"),
        ),
        (ServiceError::Busy { retry_after: wait }, 503, "temporarily_unavailable", Some("2")),
        (ServiceError::InvalidSession, 500, "server_error", None),
        (ServiceError::Unauthorized, 500, "server_error", None),
    ] {
        let answer = token::error(&refused).answer();
        assert_eq!(answer.status, status, "{refused:?}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&answer.body).expect("json"),
            json!({"error": error})
        );
        assert_eq!(answer.header("cache-control"), Some("no-store"));
        assert_eq!(answer.header("retry-after"), retry);
    }
}

#[tokio::test]
async fn token_endpoint_answers_rfc_6749_shapes() {
    let fake = Scripted::default();
    let expires = jiff::Timestamp::now() + Duration::from_secs(3600);
    fake.answer(200, &json!({
        "grant_id": CLIENT, "access_token": "srd1_A", "access_expires_at": expires,
        "refresh_token": "srf1_R", "refresh_expires_at": expires, "resource": RESOURCE, "scope": "mcp",
    }));
    let client = client(fake);
    let answer = token::token(
        &client,
        format!("grant_type=authorization_code&client_id={CLIENT}&code=sra1_C&code_verifier=V")
            .as_bytes(),
    )
    .await;
    assert_eq!(answer.status, 200);
    let body: serde_json::Value = serde_json::from_str(&answer.body).expect("json");
    assert_eq!(
        (body["token_type"].as_str(), body["access_token"].as_str()),
        (Some("Bearer"), Some("srd1_A"))
    );
    assert!((3590..=3600).contains(&body["expires_in"].as_i64().expect("expires_in")));
    assert_eq!(
        (answer.header("cache-control"), answer.header("pragma")),
        (Some("no-store"), Some("no-cache"))
    );
    assert!(
        client.transport().last().2.expect("body").get("resource").is_none(),
        "omitted means the grant's"
    );
}

#[test]
fn bearer_tokens_and_challenges() {
    assert_eq!(bearer::bearer_token(&["Bearer srd1_x"]), Ok("srd1_x"));
    assert_eq!(bearer::bearer_token(&["bearer srd1_x"]), Ok("srd1_x"));
    assert_eq!(bearer::bearer_token(&[]), Err(bearer::BearerError::Missing));
    for malformed in
        [&["Basic x"][..], &["Bearer"], &["Bearer "], &["Bearer a", "Bearer b"], &["Bearer a b"]]
    {
        assert_eq!(
            bearer::bearer_token(malformed),
            Err(bearer::BearerError::Malformed),
            "{malformed:?}"
        );
    }
    let metadata = "https://rog.usaid.com/.well-known/oauth-protected-resource/mcp";
    let missing = bearer::unauthorized(RESOURCE, false);
    assert_eq!(missing.status, 401);
    assert_eq!(
        missing.header("www-authenticate"),
        Some(&*format!(r#"Bearer resource_metadata="{metadata}""#))
    );
    let invalid = bearer::unauthorized(RESOURCE, true);
    assert_eq!(
        invalid.header("www-authenticate"),
        Some(&*format!(r#"Bearer error="invalid_token", resource_metadata="{metadata}""#))
    );
    let missing = bearer::unauthorized_scoped(RESOURCE, false, Some("archive"));
    assert_eq!(missing.status, 401);
    assert_eq!(
        missing.header("www-authenticate"),
        Some(&*format!(r#"Bearer scope="archive", resource_metadata="{metadata}""#))
    );
    let invalid = bearer::unauthorized_scoped(RESOURCE, true, Some("archive"));
    assert_eq!(
        invalid.header("www-authenticate"),
        Some(&*format!(
            r#"Bearer error="invalid_token", scope="archive", resource_metadata="{metadata}""#
        ))
    );
    let scope = bearer::insufficient_scope(RESOURCE, "mcp:write");
    assert_eq!(scope.status, 403);
    assert_eq!(
        scope.header("www-authenticate"),
        Some(&*format!(
            r#"Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="{metadata}""#
        ))
    );
}

#[tokio::test]
async fn protection_introspects_and_fails_closed() {
    let active = json!({
        "active": true, "kind": "personal", "token_id": CLIENT, "user_id": CLIENT, "scope": "mcp",
        "expires_at": "2026-12-04T15:00:00Z", "identity_verified": true,
    });
    let fake = Scripted::default();
    fake.answer(200, &active)
        .answer(200, &active)
        .answer(200, &json!({"active": false}))
        .answer(503, &json!({"error": "server busy"}));
    let client = client(fake);
    let ok = bearer::protect(&client, RESOURCE, &["Bearer srp1_x"], Some("mcp")).await.expect("in");
    assert!(ok.allows("mcp"));
    assert_eq!(
        client.transport().last().2,
        Some(json!({"access_token": "srp1_x", "resource": RESOURCE}))
    );
    let denied = bearer::protect(&client, RESOURCE, &["Bearer srp1_x"], Some("mcp:write")).await;
    assert_eq!(denied.expect_err("scope").status, 403);
    assert_eq!(
        bearer::protect(&client, RESOURCE, &["Bearer srp1_x"], None)
            .await
            .expect_err("inactive")
            .status,
        401
    );
    assert_eq!(
        bearer::protect(&client, RESOURCE, &["Bearer srp1_x"], None)
            .await
            .expect_err("busy")
            .status,
        503
    );
    assert_eq!(
        bearer::protect(&client, RESOURCE, &[], None).await.expect_err("missing").status,
        401
    );
}
