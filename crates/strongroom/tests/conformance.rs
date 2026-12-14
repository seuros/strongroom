//! Runs the shared conformance vectors (`conformance/*.json`) against this
//! crate's adapter. `strongroom-rails` runs the same files; see
//! `conformance/README.md` for the format.

#![cfg(feature = "oauth")]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use strongroom::client::{
    GrantTokens, Method, ServiceClient, ServiceError, ServiceKey, Transport, TransportError,
    WireRequest, WireResponse,
};
use strongroom::client_id::validate_client_id_url;
use strongroom::oauth::authorize::{self, Decision, ResponseMode, ValidatedAuthorization};
use strongroom::oauth::transaction::{
    AuthorizationTransaction, MemoryTransactionStore, TransactionId, TransactionStore,
};
use strongroom::oauth::{OAuthConfig, bearer, metadata_document, registration, token};
use strongroom::redirect::{redirect_uri_matches, validate_redirect_uri};

fn vectors(name: &str) -> Value {
    let path = format!("{}/conformance/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    let parsed: Value = serde_json::from_str(&text).expect("valid JSON");
    assert_eq!(parsed["version"], 1, "{name}: unsupported vector version");
    parsed
}

/// Strongroom, as scripted by a vector: answers in order, records each body.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<WireResponse>>,
    bodies: Arc<Mutex<Vec<Value>>>,
}

impl Scripted {
    fn with(answer: &Value) -> Self {
        let scripted = Self::default();
        if !answer.is_null() {
            let retry_after = answer["retry_after"].as_u64().map(Duration::from_secs);
            scripted.answers.lock().expect("answers").push_back(WireResponse {
                status: u16::try_from(answer["status"].as_u64().expect("status")).expect("u16"),
                retry_after,
                body: answer["body"].to_string().into_bytes(),
            });
        }
        scripted
    }
}

impl Transport for Scripted {
    fn send(
        &self,
        request: WireRequest,
        _key: &str,
    ) -> impl Future<Output = Result<WireResponse, TransportError>> + Send {
        assert_eq!(request.method, Method::Post);
        let body = request
            .body
            .as_deref()
            .map_or(Value::Null, |b| serde_json::from_slice(b).expect("json"));
        self.bodies.lock().expect("bodies").push(body);
        let answer = self.answers.lock().expect("answers").pop_front();
        std::future::ready(Ok(answer.expect("the vector scripts no answer for this call")))
    }
}

fn client(scripted: Scripted) -> ServiceClient<Scripted> {
    let key = ServiceKey::new("srk1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").expect("key");
    ServiceClient::with_transport(scripted, "users", key).expect("namespace")
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|v| v.as_str().expect("string").to_owned())
        .collect()
}

#[test]
fn redirect_uris() {
    let vectors = vectors("redirect_uris.json");
    for case in vectors["registration"].as_array().expect("cases") {
        let uri = case["uri"].as_str().expect("uri");
        assert_eq!(
            validate_redirect_uri(uri).is_ok(),
            case["valid"].as_bool().expect("valid"),
            "{uri}"
        );
    }
    for case in vectors["matching"].as_array().expect("cases") {
        let (registered, requested) = (
            case["registered"].as_str().expect("registered"),
            case["requested"].as_str().expect("requested"),
        );
        assert_eq!(
            redirect_uri_matches(registered, requested),
            case["matches"].as_bool().expect("matches"),
            "{registered} <- {requested}"
        );
    }
}

#[test]
fn registration() {
    for case in vectors("registration.json")["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let result = registration::validate(case["body"].to_string().as_bytes());
        if let Some(error) = case["expect"].get("error").and_then(Value::as_str) {
            let refused = result.expect_err(name);
            assert_eq!((refused.status, refused.error), (400, error), "{name}");
        } else {
            let metadata = result.expect(name);
            assert_eq!(
                metadata.client_name,
                case["expect"]["client_name"].as_str().expect("name"),
                "{name}"
            );
            assert_eq!(metadata.redirect_uris, strings(&case["expect"]["redirect_uris"]), "{name}");
        }
    }
}

#[test]
fn metadata_documents() {
    let vectors = vectors("metadata_documents.json");
    for case in vectors["client_ids"].as_array().expect("client_ids") {
        let client_id = case["client_id"].as_str().expect("client_id");
        assert_eq!(
            validate_client_id_url(client_id).is_ok(),
            case["valid"].as_bool().expect("valid"),
            "{client_id}"
        );
    }
    for case in vectors["documents"].as_array().expect("documents") {
        let name = case["name"].as_str().expect("name");
        let client_id = case["client_id"].as_str().expect("client_id");
        let result = metadata_document::validate(client_id, case["body"].to_string().as_bytes());
        if let Some(error) = case["expect"].get("error").and_then(Value::as_str) {
            assert_eq!(result.expect_err(name).code(), error, "{name}");
        } else {
            let metadata = result.expect(name);
            assert_eq!(
                metadata.client_name,
                case["expect"]["client_name"].as_str().expect("name"),
                "{name}"
            );
            assert_eq!(metadata.redirect_uris, strings(&case["expect"]["redirect_uris"]), "{name}");
        }
    }
}

#[tokio::test]
async fn authorization() {
    let vectors = vectors("authorization.json");
    let mut config = OAuthConfig::new(
        vectors["config"]["issuer"].as_str().expect("issuer"),
        strings(&vectors["config"]["resources"]),
        strings(&vectors["config"]["scopes_supported"]),
    )
    .expect("config");
    if let Some(policy) = vectors["config"]["resource_scopes"].as_object() {
        for (resource, scopes) in policy {
            config =
                config.with_resource_scopes(resource, strings(scopes)).expect("resource scopes");
        }
    }
    if let Some(defaults) = vectors["config"]["resource_default_scopes"].as_object() {
        for (resource, scopes) in defaults {
            config = config
                .with_resource_default_scopes(resource, strings(scopes))
                .expect("resource default scopes");
        }
    }
    for case in vectors["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let expect = &case["expect"];
        let parsed = match authorize::parse(case["query"].as_str().expect("query")) {
            Ok(parsed) => parsed,
            Err(local) => {
                assert!(case["check"].is_null(), "{name}: Strongroom must not be asked");
                assert_eq!(Some(local.code()), expect["local_error"].as_str(), "{name}");
                continue;
            }
        };
        let scripted = Scripted::with(&case["check"]);
        let bodies = Arc::clone(&scripted.bodies);
        let client = client(scripted);
        let verdict = authorize::check(&client, &config, &parsed).await;
        if let Some(sent) = case.get("check_request") {
            assert_eq!(bodies.lock().expect("bodies").last(), Some(sent), "{name}");
        }
        match authorize::decide(&config, &parsed, verdict) {
            Decision::Consent(consent) => {
                assert_eq!(consented(&consent), expect["consent"], "{name}");
            }
            Decision::Local(local) => {
                assert_eq!(Some(local.code()), expect["local_error"].as_str(), "{name}");
            }
            Decision::Redirect(location) => {
                let to = expect["redirect"]["to"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{name}: {location}"));
                let separator = match expect["redirect"]["mode"].as_str() {
                    Some("fragment") => '#',
                    _ if to.contains('?') => '&',
                    _ => '?',
                };
                let query = location
                    .strip_prefix(to)
                    .and_then(|rest| rest.strip_prefix(separator))
                    .unwrap_or_else(|| panic!("{name}: {location}"));
                let params: BTreeMap<String, String> =
                    url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
                let expected: BTreeMap<String, String> = expect["redirect"]["params"]
                    .as_object()
                    .expect("params")
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().expect("value").to_owned()))
                    .collect();
                assert_eq!(params, expected, "{name}");
            }
        }
    }
}

fn consented(consent: &ValidatedAuthorization) -> Value {
    json!({
        "client_id": consent.client_id, "redirect_uri": consent.redirect_uri,
        "resource": consent.resource, "code_challenge": consent.code_challenge,
        "scope": consent.scope, "state": consent.state, "client_name": consent.client_name,
        "client_origin": consent.client_origin, "response_mode": consent.response_mode.as_str(),
    })
}

#[test]
fn token_parsing_and_mapping() {
    let vectors = vectors("token.json");
    for case in vectors["parse"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let result = token::parse(case["form"].as_str().expect("form").as_bytes());
        if let Some(error) = case["expect"].get("error") {
            let refused = result.expect_err(name);
            assert_eq!(
                u64::from(refused.status),
                error["status"].as_u64().expect("status"),
                "{name}"
            );
            assert_eq!(refused.error, error["error"].as_str().expect("error"), "{name}");
            continue;
        }
        let parsed = match result.expect(name) {
            token::TokenRequest::AuthorizationCode {
                client_id,
                code,
                code_verifier,
                redirect_uri,
                resources,
            } => json!({
                "grant_type": "authorization_code", "client_id": client_id, "code": code,
                "code_verifier": code_verifier, "redirect_uri": redirect_uri, "resources": resources,
            }),
            token::TokenRequest::RefreshToken { client_id, refresh_token, scope, resources } => {
                json!({
                    "grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh_token,
                    "scope": scope, "resources": resources,
                })
            }
        };
        assert_eq!(parsed, case["expect"], "{name}");
    }
    for case in vectors["mapping"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let strongroom = &case["strongroom"];
        let refused = ServiceError::from_answer(
            u16::try_from(strongroom["status"].as_u64().expect("status")).expect("u16"),
            strongroom["body"].to_string().as_bytes(),
            strongroom["retry_after"].as_u64().map(Duration::from_secs),
        );
        let answer = token::error(&refused).answer();
        assert_eq!(
            u64::from(answer.status),
            case["oauth"]["status"].as_u64().expect("status"),
            "{name}"
        );
        assert_eq!(
            serde_json::from_str::<Value>(&answer.body).expect("json"),
            case["oauth"]["body"],
            "{name}"
        );
        assert_eq!(answer.header("cache-control"), Some("no-store"), "{name}");
        let retry = case["oauth"]["retry_after"].as_u64().map(|seconds| seconds.to_string());
        assert_eq!(answer.header("retry-after").map(str::to_owned), retry, "{name}");
    }
    let success = &vectors["success"];
    let tokens: GrantTokens =
        serde_json::from_value(success["strongroom"]["body"].clone()).expect("grant tokens");
    let now: jiff::Timestamp = success["now"].as_str().expect("now").parse().expect("timestamp");
    let answer = token::success(&tokens, now);
    assert_eq!(u64::from(answer.status), success["oauth"]["status"].as_u64().expect("status"));
    assert_eq!(
        serde_json::from_str::<Value>(&answer.body).expect("json"),
        success["oauth"]["body"]
    );
    for (name, value) in success["oauth"]["headers"].as_object().expect("headers") {
        assert_eq!(answer.header(name), value.as_str(), "{name}");
    }
}

#[tokio::test]
async fn introspection() {
    let vectors = vectors("introspection.json");
    let resource = vectors["resource"].as_str().expect("resource");
    for case in vectors["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        let client = client(Scripted::with(&case["strongroom"]));
        let authorization: Vec<String> = strings(&case["authorization"]);
        let authorization: Vec<&str> = authorization.iter().map(String::as_str).collect();
        let verdict =
            bearer::protect(&client, resource, &authorization, case["required_scope"].as_str())
                .await;
        let expect = &case["expect"];
        match verdict {
            Ok(active) => {
                assert_eq!(expect["status"], 200, "{name}");
                let kind = match active {
                    strongroom::client::ActiveToken::Grant { .. } => "grant",
                    strongroom::client::ActiveToken::Personal { .. } => "personal",
                };
                let principal =
                    json!({"kind": kind, "user_id": active.user_id(), "scope": active.scope()});
                assert_eq!(principal, expect["principal"], "{name}");
            }
            Err(answer) => {
                assert_eq!(
                    u64::from(answer.status),
                    expect["status"].as_u64().expect("status"),
                    "{name}"
                );
                if let Some(challenge) = expect["www_authenticate"].as_str() {
                    assert_eq!(answer.header("www-authenticate"), Some(challenge), "{name}");
                }
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transactions() {
    for scenario in vectors("transactions.json")["scenarios"].as_array().expect("scenarios") {
        let name = scenario["name"].as_str().expect("name");
        let store = Arc::new(MemoryTransactionStore::default());
        for put in scenario["put"].as_array().expect("put") {
            let ttl = Duration::from_secs(put["ttl_seconds"].as_u64().expect("ttl"));
            let transaction = AuthorizationTransaction {
                id: TransactionId::from_form(put["id"].as_str().expect("id")),
                browser_session: put["browser_session"].as_str().expect("browser").to_owned(),
                request: ValidatedAuthorization {
                    client_id: "c".into(),
                    redirect_uri: "https://a.test/cb".into(),
                    resource: "https://a.test/mcp".into(),
                    code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
                    scope: String::new(),
                    state: None,
                    response_mode: ResponseMode::Query,
                    client_name: "c".into(),
                    client_origin: "dynamic".into(),
                },
                expires_at: SystemTime::now() + ttl,
            };
            store.put(transaction).await.expect("put");
        }
        for step in scenario["steps"].as_array().expect("steps") {
            let id = step["consume"]["id"].as_str().expect("id").to_owned();
            let browser = step["consume"]["browser_session"].as_str().expect("browser").to_owned();
            let racers: Vec<_> = (0..step["concurrent"].as_u64().expect("concurrent"))
                .map(|_| {
                    let (store, id, browser) = (Arc::clone(&store), id.clone(), browser.clone());
                    tokio::spawn(async move {
                        store.consume(&TransactionId::from_form(&id), &browser).await.is_some()
                    })
                })
                .collect();
            let mut winners = 0_u64;
            for racer in racers {
                winners += u64::from(racer.await.expect("task"));
            }
            assert_eq!(winners, step["expect_winners"].as_u64().expect("winners"), "{name}");
        }
    }
}
