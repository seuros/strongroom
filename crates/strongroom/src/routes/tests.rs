use serde_json::json;

use super::*;
use crate::client::fake::{Scripted, client};
use crate::oauth::transaction::MemoryTransactionStore;

const ISSUER: &str = "https://rog.usaid.com";
const RESOURCE: &str = "https://rog.usaid.com/mcp";
const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CLIENT: &str = "0193a0b0-0000-7000-8000-000000000001";

/// MOCKED: the application's own pages and sessions, from plain headers.
#[derive(Debug)]
struct Pages;

fn header(req: &Request, name: &str) -> Option<String> {
    req.headers().get(name).and_then(|value| value.to_str().ok()).map(str::to_owned)
}

fn page(status: u16, body: &str) -> Response {
    into_response(HttpAnswer { status, headers: Vec::new(), body: body.to_owned() })
}

impl ConsentApp for Pages {
    fn browser_session(&self, req: &Request) -> Option<String> {
        header(req, "x-browser")
    }

    fn session_token(&self, req: &Request) -> Option<String> {
        header(req, "x-session")
    }

    fn csrf_valid(&self, _req: &Request, proof: &str) -> bool {
        proof == "csrf-ok"
    }

    fn consent(&self, _req: &Request, transaction: &AuthorizationTransaction) -> Response {
        page(200, transaction.id.as_str())
    }

    fn error_page(&self, error: LocalError) -> Response {
        page(400, error.code())
    }
}

type App = OAuthApp<Pages, MemoryTransactionStore, Scripted>;

fn app(fake: Scripted) -> Arc<App> {
    let config =
        OAuthConfig::new(ISSUER, [RESOURCE.to_owned()], ["mcp".to_owned()]).expect("config");
    Arc::new(OAuthApp::new(
        config,
        Arc::new(client(fake)),
        MemoryTransactionStore::default(),
        Pages,
    ))
}

async fn send(router: &Router, request: Request) -> (u16, Vec<(String, String)>, String) {
    let Ok(response) = router.serve(request).await else { panic!("router error") };
    let (parts, body) = response.into_parts();
    let headers = parts
        .headers
        .iter()
        .map(|(name, value)| {
            (name.as_str().to_owned(), value.to_str().unwrap_or_default().to_owned())
        })
        .collect();
    let body = body.collect().await.expect("body").to_bytes();
    (parts.status.as_u16(), headers, String::from_utf8(body.to_vec()).expect("utf-8"))
}

fn get(uri: &str, headers: &[(&str, &str)]) -> Request {
    headers
        .iter()
        .fold(Request::builder().method("GET").uri(uri), |b, (name, value)| b.header(*name, *value))
        .body(Body::empty())
        .expect("request")
}

fn post(uri: &str, headers: &[(&str, &str)], body: String) -> Request {
    headers
        .iter()
        .fold(Request::builder().method("POST").uri(uri), |b, (name, value)| {
            b.header(*name, *value)
        })
        .body(Body::from(body))
        .expect("request")
}

fn location(headers: &[(String, String)]) -> &str {
    &headers.iter().find(|(name, _)| name == "location").expect("location").1
}

#[tokio::test]
async fn discovery_documents_are_served() {
    let router = oauth_router(&app(Scripted::default()));
    let (status, _, body) =
        send(&router, get(crate::oauth::AUTHORIZATION_SERVER_METADATA_PATH, &[])).await;
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&body).expect("json")["issuer"], ISSUER);
    let (status, _, body) =
        send(&router, get("/.well-known/oauth-protected-resource/mcp", &[])).await;
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).expect("json")["resource"],
        RESOURCE
    );
}

#[tokio::test]
async fn consent_round_trip_consumes_the_transaction_once() {
    let fake = Scripted::default();
    // Two consents: each looks the client up, then mints a code.
    for _ in 0..2 {
        fake.answer(
            200,
            &json!({"redirect_uri": REDIRECT, "client_name": "Claude", "client_origin": "dynamic"}),
        )
        .answer(201, &json!({"code": "sra1_CODE", "expires_at": "2026-12-04T15:00:00Z"}));
    }
    let app = app(fake);
    let router = oauth_router(&app);
    let query = format!(
        "/oauth/authorize?response_type=code&client_id={CLIENT}&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=s1&scope=mcp",
        url::form_urlencoded::byte_serialize(REDIRECT.as_bytes()).collect::<String>()
    );
    assert_eq!(send(&router, get(&query, &[])).await.2, "no_browser_session");
    let (status, _, transaction) = send(&router, get(&query, &[("x-browser", "b1")])).await;
    assert_eq!(status, 200, "{transaction}");
    let device = "019b4f2e-7c1a-7d3e-9a10-5b6c7d8e9f00";
    let form = |csrf: &str| {
        format!("transaction={transaction}&decision=approve&csrf={csrf}&device={device}")
    };
    let headers = [("x-browser", "b1"), ("x-session", "sr1_MEMBER")];
    // A failed CSRF proof leaves the transaction in place.
    assert_eq!(
        send(&router, post("/oauth/authorize", &headers, form("bad"))).await.2,
        "transaction_invalid"
    );
    assert_eq!(
        send(
            &router,
            post("/oauth/authorize", &[("x-browser", "b2"), ("x-session", "x")], form("csrf-ok"))
        )
        .await
        .2,
        "transaction_invalid",
        "another browser cannot use it"
    );
    for bad in ["x".to_owned(), format!("&device={device}")] {
        let form = format!("{}{bad}", form("csrf-ok"));
        assert_eq!(
            send(&router, post("/oauth/authorize", &headers, form)).await.2,
            "transaction_invalid",
            "a malformed or repeated device leaves the transaction in place"
        );
    }
    let (status, headers_out, _) =
        send(&router, post("/oauth/authorize", &headers, form("csrf-ok"))).await;
    assert_eq!(status, 302);
    assert_eq!(
        location(&headers_out),
        format!("{REDIRECT}?code=sra1_CODE&state=s1&iss=https%3A%2F%2Frog.usaid.com")
    );
    let sent = app.client.transport().last().2.expect("codes body");
    assert_eq!(sent["session_token"], "sr1_MEMBER");
    assert_eq!(sent["client_device_id"], device, "the device the consent form named");
    assert_eq!(sent["resource"], RESOURCE, "the default resource for a client that omitted it");
    let (_, _, unnamed) = send(&router, get(&query, &[("x-browser", "b1")])).await;
    let empty = format!("transaction={unnamed}&decision=approve&csrf=csrf-ok&device=");
    assert_eq!(send(&router, post("/oauth/authorize", &headers, empty)).await.0, 302);
    let sent = app.client.transport().last().2.expect("codes body");
    assert!(sent.get("client_device_id").is_none(), "an empty device names none");
    assert_eq!(
        send(&router, post("/oauth/authorize", &headers, form("csrf-ok"))).await.2,
        "transaction_invalid"
    );
}

#[tokio::test]
async fn registration_and_token_endpoints_pass_through_the_adapter() {
    let fake = Scripted::default();
    fake.answer(201, &json!({"client_id": CLIENT, "name": "Claude", "redirect_uris": [REDIRECT]}))
        .answer(400, &json!({"error": "invalid_grant"}));
    let router = oauth_router(&app(fake));
    let registration = json!({"token_endpoint_auth_method": "none", "redirect_uris": [REDIRECT], "client_name": "Claude"});
    let (status, headers, body) =
        send(&router, post("/oauth/register", &[], registration.to_string())).await;
    assert_eq!(status, 201);
    assert!(headers.contains(&("cache-control".to_owned(), "no-store".to_owned())));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&body).expect("json")["token_endpoint_auth_method"],
        "none"
    );
    // The token endpoint reads only a form body; anything else never reaches Strongroom.
    let form = format!("grant_type=authorization_code&client_id={CLIENT}&code=c&code_verifier=v");
    for headers in [
        vec![],
        vec![("content-type", "application/json")],
        vec![("content-type", "text/plain; charset=utf-8")],
        vec![("content-type", "application/x-www-form-urlencoded; charset=latin1")],
        vec![("content-type", "application/x-www-form-urlencoded; boundary=x")],
        vec![
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
    ] {
        let content_type = headers.clone();
        let (status, _, body) = send(&router, post("/oauth/token", &headers, form.clone())).await;
        assert_eq!(status, 400, "{content_type:?}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).expect("json")["error"],
            "invalid_request"
        );
    }
    // A value that does not decode counts, and refuses: it is never skipped.
    for raw in [
        &b"application/x-www-form-urlencoded\xff"[..],
        b"application/x-www-form-urlencoded; charset=utf-\xe9",
    ] {
        let value = ::rama::http::HeaderValue::from_bytes(raw).expect("obs-text value");
        let request = Request::builder()
            .method("POST")
            .uri("/oauth/token")
            .header("content-type", value)
            .body(Body::from(form.clone()))
            .expect("request");
        assert_eq!(send(&router, request).await.0, 400);
    }
    let undecodable = ::rama::http::HeaderValue::from_bytes(b"x\xff").expect("obs-text value");
    let mixed = Request::builder()
        .method("POST")
        .uri("/oauth/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-type", undecodable)
        .body(Body::from(form.clone()))
        .expect("request");
    assert_eq!(send(&router, mixed).await.0, 400, "two headers, one undecodable");
    let form_type = [("content-type", "application/x-www-form-urlencoded; charset=UTF-8")];
    let (status, _, body) = send(&router, post("/oauth/token", &form_type, form)).await;
    assert_eq!((status, body.as_str()), (400, r#"{"error":"invalid_grant"}"#));
}

/// MOCKED: the protected endpoint, echoing the principal it was handed.
#[derive(Debug, Clone)]
struct Echo;

impl Service<Request> for Echo {
    type Output = Response;
    type Error = Infallible;

    fn serve(&self, req: Request) -> impl Future<Output = Result<Response, Infallible>> + Send {
        let principal = req.extensions().get_ref::<Principal>().cloned();
        let user =
            principal.map_or_else(String::new, |Principal(active)| active.user_id().to_string());
        std::future::ready(Ok(page(200, &user)))
    }
}

#[tokio::test]
async fn the_bearer_layer_hands_the_principal_on_or_challenges() {
    let fake = Scripted::default();
    fake.answer(200, &json!({
        "active": true, "kind": "grant", "grant_id": CLIENT, "client_id": CLIENT, "user_id": CLIENT,
        "scope": "mcp", "expires_at": "2026-12-04T15:00:00Z", "identity_verified": true,
    }))
    .answer(200, &json!({"active": false}));
    let protected = BearerAuth::new(Echo, Arc::new(client(fake)), RESOURCE).requiring("mcp");
    let answer = |req| async { protected.serve(req).await.expect("infallible") };
    let ok = answer(get("/mcp", &[("authorization", "Bearer srd1_x")])).await;
    assert_eq!(ok.status(), 200);
    let body = ok.into_body().collect().await.expect("body").to_bytes();
    assert_eq!(&body[..], CLIENT.as_bytes());
    let inactive = answer(get("/mcp", &[("authorization", "Bearer srd1_x")])).await;
    assert_eq!(inactive.status(), 401);
    let missing = answer(get("/mcp", &[])).await;
    assert_eq!(missing.status(), 401);
    assert_eq!(
        missing.headers()["www-authenticate"],
        // The scope the layer requires, so a client asks for it at once (MCP 2025-11-25).
        r#"Bearer scope="mcp", resource_metadata="https://rog.usaid.com/.well-known/oauth-protected-resource/mcp""#
    );
}

fn named<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(header, _)| header == name).map(|(_, value)| value.as_str())
}

#[tokio::test]
async fn a_browser_client_may_read_what_it_calls_itself_and_never_the_consent_page() {
    const ORIGIN: &str = "access-control-allow-origin";
    let router = oauth_router(&app(Scripted::default()));
    let options = |uri: &str| {
        Request::builder()
            .method("OPTIONS")
            .uri(uri)
            .header("origin", "https://inspector.example")
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .expect("request")
    };

    // Discovery, for the server and for the resource.
    for path in [
        crate::oauth::AUTHORIZATION_SERVER_METADATA_PATH,
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let (status, headers, _) = send(&router, get(path, &[])).await;
        assert_eq!((status, named(&headers, ORIGIN)), (200, Some("*")), "{path}");
        let (status, headers, body) = send(&router, options(path)).await;
        assert_eq!((status, body.as_str()), (204, ""), "{path}");
        assert_eq!(named(&headers, ORIGIN), Some("*"));
        assert_eq!(named(&headers, "access-control-allow-methods"), Some("GET"));
    }

    // Registration and the token endpoint, refusals included: a client that
    // cannot read its error cannot recover from it.
    for path in [crate::oauth::REGISTER_PATH, crate::oauth::TOKEN_PATH, crate::oauth::REVOKE_PATH] {
        let (status, headers, _) = send(&router, options(path)).await;
        assert_eq!(status, 204, "{path}");
        assert_eq!(named(&headers, "access-control-allow-methods"), Some("POST"));
        assert_eq!(
            named(&headers, "access-control-allow-headers"),
            Some("content-type, mcp-protocol-version")
        );
        let (status, headers, _) = send(&router, post(path, &[], "not a request".to_owned())).await;
        assert_eq!((status, named(&headers, ORIGIN)), (400, Some("*")), "{path}");
    }

    // The authorization endpoint carries the member's cookies: no origin may
    // read it, with or without a session.
    let (_, headers, _) = send(&router, get(crate::oauth::AUTHORIZE_PATH, &[])).await;
    assert_eq!(named(&headers, ORIGIN), None);
    let (_, headers, _) =
        send(&router, post(crate::oauth::AUTHORIZE_PATH, &[], String::new())).await;
    assert_eq!(named(&headers, ORIGIN), None);
    // No header may ever pair the wildcard with credentials.
    let (_, headers, _) = send(&router, options(crate::oauth::TOKEN_PATH)).await;
    assert_eq!(named(&headers, "access-control-allow-credentials"), None);
}
