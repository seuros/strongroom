//! rama helpers (feature `rama`): the OAuth endpoints of an application as a
//! [`Router`], and a bearer-introspection service for its protected resource.
//!
//! The application keeps what is its own through [`ConsentApp`]: its browser
//! session, its member's Strongroom session token, its CSRF proof, and the
//! consent and error pages it renders.
//!
//! | Method | Path | Served by |
//! | --- | --- | --- |
//! | `GET` | `/.well-known/oauth-authorization-server` | [`OAuthConfig::authorization_server_metadata`] |
//! | `GET` | `/.well-known/oauth-protected-resource[/<resource path>]` | [`OAuthConfig::protected_resource_metadata`] |
//! | `POST` | `/oauth/register` | [`registration::register`] |
//! | `GET` | `/oauth/authorize` | [`authorize::authorize`], then a transaction and [`ConsentApp::consent`] |
//! | `POST` | `/oauth/authorize` | the consent form: `transaction`, `decision` (`approve` or `deny`), `csrf` |
//! | `POST` | `/oauth/token` | [`token::token`] |

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use ::rama::Service;
use ::rama::extensions::ExtensionsRef as _;
use ::rama::http::body::CollectOptions;
use ::rama::http::body::util::BodyExt as _;
use ::rama::http::service::web::Router;
use ::rama::http::{Body, HeaderValue, Request, Response, StatusCode};
use uuid::Uuid;

use crate::client::{ActiveToken, HttpTransport, ServiceClient, Transport};
use crate::oauth::authorize::{self, Decision, LocalError};
use crate::oauth::transaction::{self, AuthorizationTransaction, TransactionId, TransactionStore};
use crate::oauth::{HttpAnswer, OAuthConfig, bearer, registration, revocation, token};

/// Largest request body the OAuth endpoints read.
const MAX_BODY_BYTES: usize = 16 * 1024;
/// How long a body may take to arrive.
const BODY_TIMEOUT: Duration = Duration::from_secs(5);

/// What only the application knows. Implementations must be cheap: they run
/// on every authorization request.
pub trait ConsentApp: Send + Sync + 'static {
    /// The browser session this request belongs to (an opaque, server-side
    /// reference, such as a session ID's digest); `None` when it has none.
    fn browser_session(&self, req: &Request) -> Option<String>;

    /// The member's own Strongroom session token, when they are logged in.
    fn session_token(&self, req: &Request) -> Option<String>;

    /// Whether `proof` is the consent form's CSRF proof for this request.
    fn csrf_valid(&self, req: &Request, proof: &str) -> bool;

    /// The consent page for `transaction` (show `client_name` as an
    /// unverified label unless `client_origin` is `preregistered`, beside the
    /// redirect host), or a login redirect that comes back here when no
    /// member is logged in. The form posts `transaction`, `decision` and
    /// `csrf` to `POST /oauth/authorize`, and may post `device`: the
    /// `device_id` of the member's device the tokens go to.
    fn consent(&self, req: &Request, transaction: &AuthorizationTransaction) -> Response;

    /// An error page: never a redirect to the client.
    fn error_page(&self, error: LocalError) -> Response;
}

/// The OAuth side of an application: its configuration, its Strongroom
/// client, its transaction store and its own pages.
#[derive(Debug)]
pub struct OAuthApp<A, S, T = HttpTransport> {
    pub config: OAuthConfig,
    pub client: Arc<ServiceClient<T>>,
    pub store: S,
    pub app: A,
    /// How long a member has to decide.
    pub transaction_ttl: Duration,
}

impl<A, S, T> OAuthApp<A, S, T> {
    /// An app with the default ten-minute transactions.
    pub const fn new(config: OAuthConfig, client: Arc<ServiceClient<T>>, store: S, app: A) -> Self {
        Self { config, client, store, app, transaction_ttl: transaction::DEFAULT_TTL }
    }
}

/// Turns an adapter answer into a rama response.
#[must_use]
pub fn into_response(answer: HttpAnswer) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(answer.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (name, value) in &answer.headers {
        builder = builder.header(*name, value.as_str());
    }
    builder.body(Body::from(answer.body)).unwrap_or_else(|_| {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        response
    })
}

#[derive(Clone, Copy, Debug)]
enum Route {
    ServerMetadata,
    ResourceMetadata(usize),
    Register,
    Authorize,
    Decide,
    Token,
    Revoke,
    /// A browser's preflight for an endpoint that takes these methods.
    Preflight(&'static str),
}

impl Route {
    /// Whether a page on another origin may read the answer. The endpoints
    /// a client calls by itself take no cookie and no credential a browser
    /// adds, so any origin may: that is what lets an MCP client that runs in
    /// a browser tab discover, register and exchange its code. The
    /// authorization endpoint is a navigation and carries the member's
    /// cookies: it is never readable across origins.
    const fn shared(self) -> bool {
        !matches!(self, Self::Authorize | Self::Decide)
    }
}

/// One OAuth endpoint over a shared app.
struct Endpoint<A, S, T> {
    app: Arc<OAuthApp<A, S, T>>,
    route: Route,
}

impl<A, S, T> Clone for Endpoint<A, S, T> {
    fn clone(&self) -> Self {
        Self { app: Arc::clone(&self.app), route: self.route }
    }
}

/// The OAuth endpoints of `app` on a new router; merge your own routes in.
#[must_use]
pub fn oauth_router<A, S, T>(app: &Arc<OAuthApp<A, S, T>>) -> Router
where
    A: ConsentApp,
    S: TransactionStore + 'static,
    T: Transport + 'static,
{
    let endpoint = |route| Endpoint { app: Arc::clone(app), route };
    let mut router = Router::new()
        .with_get(crate::oauth::AUTHORIZATION_SERVER_METADATA_PATH, endpoint(Route::ServerMetadata))
        .with_post(crate::oauth::REGISTER_PATH, endpoint(Route::Register))
        .with_get(crate::oauth::AUTHORIZE_PATH, endpoint(Route::Authorize))
        .with_post(crate::oauth::AUTHORIZE_PATH, endpoint(Route::Decide))
        .with_post(crate::oauth::TOKEN_PATH, endpoint(Route::Token))
        .with_post(crate::oauth::REVOKE_PATH, endpoint(Route::Revoke))
        .with_options(crate::oauth::REVOKE_PATH, endpoint(Route::Preflight("POST")))
        .with_options(
            crate::oauth::AUTHORIZATION_SERVER_METADATA_PATH,
            endpoint(Route::Preflight("GET")),
        )
        .with_options(crate::oauth::REGISTER_PATH, endpoint(Route::Preflight("POST")))
        .with_options(crate::oauth::TOKEN_PATH, endpoint(Route::Preflight("POST")));
    for (index, resource) in app.config.resources().iter().enumerate() {
        let path = OAuthConfig::protected_resource_metadata_path(resource);
        router = router
            .with_get(&path, endpoint(Route::ResourceMetadata(index)))
            .with_options(&path, endpoint(Route::Preflight("GET")));
    }
    router
}

async fn read(body: Body) -> Option<Vec<u8>> {
    let options = CollectOptions::new().with_max_size(MAX_BODY_BYTES).with_timeout(BODY_TIMEOUT);
    body.collect_with(options).await.ok().map(|collected| collected.to_bytes().to_vec())
}

async fn body(req: Request) -> Option<Vec<u8>> {
    read(req.into_body()).await
}

/// Every raw value of header `name`, undecodable ones included.
fn raw_header_values<'a>(req: &'a Request, name: &str) -> Vec<&'a [u8]> {
    req.headers().get_all(name).iter().map(HeaderValue::as_bytes).collect()
}

fn query(req: &Request) -> String {
    req.uri().query().map_or_else(String::new, |query| query.as_encoded_str().into_owned())
}

impl<A, S, T> Service<Request> for Endpoint<A, S, T>
where
    A: ConsentApp,
    S: TransactionStore + 'static,
    T: Transport + 'static,
{
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let app = &*self.app;
        let config = &app.config;
        let mut response = match self.route {
            Route::Preflight(methods) => preflight(methods),
            Route::ServerMetadata => {
                into_response(HttpAnswer::json(200, &config.authorization_server_metadata()))
            }
            Route::ResourceMetadata(index) => {
                let resource = &config.resources()[index];
                let metadata = config.protected_resource_metadata(resource).unwrap_or_default();
                into_response(HttpAnswer::json(200, &metadata))
            }
            Route::Register => match body(req).await {
                Some(body) => into_response(registration::register(&app.client, &body).await),
                None => into_response(crate::oauth::OAuthError::invalid_request().answer()),
            },
            Route::Token | Route::Revoke
                if !token::is_form(&raw_header_values(&req, "content-type")) =>
            {
                into_response(
                    crate::oauth::OAuthError::invalid_request()
                        .described("the body must be application/x-www-form-urlencoded")
                        .answer(),
                )
            }
            Route::Revoke => match body(req).await {
                Some(body) => into_response(revocation::revoke(&app.client, &body).await),
                None => into_response(crate::oauth::OAuthError::invalid_request().answer()),
            },
            Route::Token => match body(req).await {
                Some(body) => into_response(token::token(&app.client, &body).await),
                None => into_response(crate::oauth::OAuthError::invalid_request().answer()),
            },
            Route::Authorize => authorize_page(app, &req).await,
            Route::Decide => decide(app, req).await,
        };
        if self.route.shared() {
            response
                .headers_mut()
                .insert("access-control-allow-origin", HeaderValue::from_static("*"));
        }
        Ok(response)
    }
}

/// The answer to a preflight: the method the endpoint takes, the headers a
/// client sends (a JSON or form body, and the protocol version an MCP client
/// adds to its discovery requests), cacheable for ten minutes.
fn preflight(methods: &'static str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NO_CONTENT;
    let headers = response.headers_mut();
    headers.insert("access-control-allow-methods", HeaderValue::from_static(methods));
    headers.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("content-type, mcp-protocol-version"),
    );
    headers.insert("access-control-max-age", HeaderValue::from_static("600"));
    response
}

async fn authorize_page<A, S, T>(app: &OAuthApp<A, S, T>, req: &Request) -> Response
where
    A: ConsentApp,
    S: TransactionStore,
    T: Transport,
{
    let Some(browser_session) = app.app.browser_session(req) else {
        return app.app.error_page(LocalError::NoBrowserSession);
    };
    match authorize::authorize(&app.client, &app.config, &query(req)).await {
        Decision::Consent(validated) => {
            let Ok(transaction) =
                AuthorizationTransaction::new(validated, browser_session, app.transaction_ttl)
            else {
                return app.app.error_page(LocalError::Unavailable);
            };
            if app.store.put(transaction.clone()).await.is_err() {
                return app.app.error_page(LocalError::Unavailable);
            }
            app.app.consent(req, &transaction)
        }
        Decision::Local(local) => app.app.error_page(local),
        Decision::Redirect(location) => into_response(HttpAnswer::redirect(location)),
    }
}

/// The consent form: the decision applies to the consumed transaction's own
/// fields. The form adds only the member's device, which Strongroom checks.
async fn decide<A, S, T>(app: &OAuthApp<A, S, T>, req: Request) -> Response
where
    A: ConsentApp,
    S: TransactionStore,
    T: Transport,
{
    let Some(browser_session) = app.app.browser_session(&req) else {
        return app.app.error_page(LocalError::NoBrowserSession);
    };
    let session_token = app.app.session_token(&req);
    // The headers decide the CSRF proof; the body holds the form.
    let (parts, form) = req.into_parts();
    let head = Request::from_parts(parts, Body::empty());
    let Some(form) = read(form).await.and_then(|bytes| String::from_utf8(bytes).ok()) else {
        return app.app.error_page(LocalError::TransactionInvalid);
    };
    let pairs = crate::oauth::pairs(&form);
    let field = |name| crate::oauth::single(&pairs, name).ok().flatten();
    let (Some(id), Some(decision), Some(csrf)) =
        (field("transaction"), field("decision"), field("csrf"))
    else {
        return app.app.error_page(LocalError::TransactionInvalid);
    };
    if !matches!(decision, "approve" | "deny") || !app.app.csrf_valid(&head, csrf) {
        return app.app.error_page(LocalError::TransactionInvalid);
    }
    // An empty `device` is the form's "none" option.
    let Ok(Ok(device)) = crate::oauth::single(&pairs, "device")
        .map(|id| id.filter(|id| !id.is_empty()).map(Uuid::parse_str).transpose())
    else {
        return app.app.error_page(LocalError::TransactionInvalid);
    };
    let Some(transaction) =
        app.store.consume(&TransactionId::from_form(id), &browser_session).await
    else {
        return app.app.error_page(LocalError::TransactionInvalid);
    };
    if decision == "deny" {
        return into_response(HttpAnswer::redirect(transaction::deny(&app.config, &transaction)));
    }
    let Some(session_token) = session_token else {
        return app.app.error_page(LocalError::LoginRequired);
    };
    match transaction::approve(&app.client, &app.config, &transaction, &session_token, device).await
    {
        Ok(location) => into_response(HttpAnswer::redirect(location)),
        Err(transaction::ApprovalError::LoginRequired) => {
            app.app.error_page(LocalError::LoginRequired)
        }
        Err(transaction::ApprovalError::InvalidDevice) => {
            app.app.error_page(LocalError::InvalidDevice)
        }
        Err(transaction::ApprovalError::Unavailable) => app.app.error_page(LocalError::Unavailable),
    }
}

/// The authenticated caller of a protected request, in its extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal(pub ActiveToken);

impl ::rama::extensions::Extension for Principal {}

/// Introspects every request's bearer token before `inner` sees it.
///
/// `401` with the challenge without a live token, `403
/// insufficient_scope` without `required_scope`, `503` when Strongroom cannot
/// answer. `inner` finds a [`Principal`] in the request's extensions.
#[derive(Debug)]
pub struct BearerAuth<S, T = HttpTransport> {
    inner: S,
    client: Arc<ServiceClient<T>>,
    resource: Arc<str>,
    required_scope: Option<Arc<str>>,
}

impl<S: Clone, T> Clone for BearerAuth<S, T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            client: Arc::clone(&self.client),
            resource: Arc::clone(&self.resource),
            required_scope: self.required_scope.clone(),
        }
    }
}

impl<S, T> BearerAuth<S, T> {
    /// Protects `inner` as `resource`, which comes from the application's own
    /// configuration, never from the request.
    pub fn new(inner: S, client: Arc<ServiceClient<T>>, resource: &str) -> Self {
        Self { inner, client, resource: resource.into(), required_scope: None }
    }

    /// Also requires every token of `scope`.
    #[must_use]
    pub fn requiring(mut self, scope: &str) -> Self {
        self.required_scope = Some(scope.into());
        self
    }
}

impl<S, T> Service<Request> for BearerAuth<S, T>
where
    S: Service<Request, Output = Response, Error = Infallible>,
    T: Transport + 'static,
{
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let authorization: Vec<&str> = req
            .headers()
            .get_all("authorization")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        let verdict = bearer::protect(
            &self.client,
            &self.resource,
            &authorization,
            self.required_scope.as_deref(),
        )
        .await;
        match verdict {
            Ok(active) => {
                req.extensions().insert(Principal(active));
                self.inner.serve(req).await
            }
            Err(answer) => Ok(into_response(answer)),
        }
    }
}

#[cfg(test)]
mod tests;
