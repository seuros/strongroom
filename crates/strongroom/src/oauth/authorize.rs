//! The authorization endpoint.
//!
//! [`parse`] reads the query (refusing repeated parameters), [`check`] asks
//! Strongroom (`/authorizations/check`), and [`decide`] turns both into one of
//! three outcomes: show consent, show a **local** error page (an unknown
//! client or an unmatched redirect URI: never redirect there), or redirect
//! back with an OAuth error, carrying `iss` and the client's `state`.
//! [`authorize`] does all three.
//!
//! Every redirect back honours the request's `response_mode` (OAuth 2.0
//! Multiple Response Type Encoding Practices): `query` (the default) or
//! `fragment`, as the Matrix Client-Server API requires both. Any other value
//! is refused with `invalid_request`, sent back in the query.

use std::fmt;

use super::{OAuthConfig, pairs, single};
use crate::client::{
    Approval, AuthorizationCheck, CheckRefusal, Resources, ServiceClient, ServiceError, Transport,
};

/// Where a redirect back puts its parameters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ResponseMode {
    /// `?code=…&state=…&iss=…`, after any query the redirect URI has.
    #[default]
    Query,
    /// `#code=…&state=…&iss=…`, the redirect URI's own query kept as is.
    Fragment,
}

impl ResponseMode {
    /// Every mode, as discovery advertises them (`response_modes_supported`).
    pub const SUPPORTED: [&'static str; 2] = ["query", "fragment"];

    /// The `response_mode` value; `None` for one this endpoint does not serve.
    #[must_use]
    pub fn from_param(value: &str) -> Option<Self> {
        match value {
            "query" => Some(Self::Query),
            "fragment" => Some(Self::Fragment),
            _ => None,
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Fragment => "fragment",
        }
    }
}

/// A parsed authorization request. The shapes Strongroom checks are kept
/// raw: [`decide`] reads its verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationParams {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub resources: Vec<String>,
    pub scope: String,
    /// Sent back unchanged on every redirect; `None` when absent or repeated.
    pub state: Option<String>,
    /// Where every redirect back puts its parameters: `query` when absent,
    /// repeated or unsupported (the last two are refused).
    pub response_mode: ResponseMode,
    /// A refusal found here (a repeated parameter, a missing or malformed
    /// field), sent back as a redirect once Strongroom confirmed the client
    /// and its redirect URI.
    pub problem: Option<&'static str>,
}

/// An error page the application shows itself: the request cannot be trusted
/// to redirect anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalError {
    /// `client_id` missing or repeated.
    MissingClient,
    /// `redirect_uri` missing or repeated.
    MissingRedirectUri,
    /// Strongroom knows no such client in the namespace (or it is retired).
    UnknownClient,
    /// The redirect URI matches none the client registered.
    RedirectMismatch,
    /// Strongroom could not answer: fail closed, try again later.
    Unavailable,
    /// The request came without a browser session to bind a transaction to.
    NoBrowserSession,
    /// The consent form named a transaction that is used, expired, another
    /// browser's, or whose CSRF proof failed.
    TransactionInvalid,
    /// The member's Strongroom session ended before they approved.
    LoginRequired,
    /// The consent named a device that is not an active device of the member.
    InvalidDevice,
    /// Strongroom refused the request without a redirect URI to send it
    /// back to.
    InvalidRequest,
}

impl LocalError {
    /// A stable code for the page and for logs.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingClient => "missing_client",
            Self::MissingRedirectUri => "missing_redirect_uri",
            Self::UnknownClient => "unknown_client",
            Self::RedirectMismatch => "redirect_mismatch",
            Self::Unavailable => "temporarily_unavailable",
            Self::NoBrowserSession => "no_browser_session",
            Self::TransactionInvalid => "transaction_invalid",
            Self::LoginRequired => "login_required",
            Self::InvalidDevice => "invalid_device",
            Self::InvalidRequest => "invalid_request",
        }
    }
}

/// An authorization request Strongroom approved: the whole validated request,
/// to keep in a server-side transaction until the member decides.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedAuthorization {
    pub client_id: String,
    /// The concrete URI (a loopback port included).
    pub redirect_uri: String,
    pub resource: String,
    pub code_challenge: String,
    pub scope: String,
    pub state: Option<String>,
    /// Where the redirect back puts `code` (or `error`), `state` and `iss`.
    pub response_mode: ResponseMode,
    /// Show as an unverified label unless `client_origin` is `preregistered`.
    pub client_name: String,
    pub client_origin: String,
}

impl fmt::Debug for ValidatedAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedAuthorization")
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("resource", &self.resource)
            .field("scope", &self.scope)
            .field("response_mode", &self.response_mode)
            .field("client_origin", &self.client_origin)
            .finish_non_exhaustive()
    }
}

/// What to do with an authorization request. `Debug` never shows a
/// redirect's `Location`.
#[derive(Clone, PartialEq, Eq)]
pub enum Decision {
    /// Show the consent page; keep this in a transaction.
    Consent(ValidatedAuthorization),
    /// Show an error page; never redirect.
    Local(LocalError),
    /// Send the browser back with an OAuth error (`Location` value).
    Redirect(String),
}

impl fmt::Debug for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Consent(request) => f.debug_tuple("Consent").field(request).finish(),
            Self::Local(error) => f.debug_tuple("Local").field(error).finish(),
            Self::Redirect(_) => f.write_str("Redirect(<redacted>)"),
        }
    }
}

/// Reads the query of `GET /oauth/authorize`.
///
/// # Errors
///
/// A [`LocalError`] when `client_id` or `redirect_uri` is missing or
/// repeated: nothing can be trusted to redirect.
pub fn parse(query: &str) -> Result<AuthorizationParams, LocalError> {
    let pairs = pairs(query);
    let client_id = single(&pairs, "client_id").ok().flatten().ok_or(LocalError::MissingClient)?;
    let redirect_uri =
        single(&pairs, "redirect_uri").ok().flatten().ok_or(LocalError::MissingRedirectUri)?;
    let mut problem = None;
    let mut refuse = |code: &'static str| {
        problem.get_or_insert(code);
    };
    let mut field = |name: &str| {
        single(&pairs, name).map_or_else(
            |()| {
                refuse("invalid_request");
                String::new()
            },
            |value| value.unwrap_or_default().to_owned(),
        )
    };
    let response_type = field("response_type");
    let code_challenge = field("code_challenge");
    let code_challenge_method = field("code_challenge_method");
    let scope = field("scope");
    let state = single(&pairs, "state");
    if state.is_err() {
        refuse("invalid_request");
    }
    let state = state.ok().flatten().map(str::to_owned);
    let response_mode = match single(&pairs, "response_mode") {
        Ok(None) => ResponseMode::Query,
        Ok(Some(value)) => ResponseMode::from_param(value).unwrap_or_else(|| {
            refuse("invalid_request");
            ResponseMode::Query
        }),
        Err(()) => {
            refuse("invalid_request");
            ResponseMode::Query
        }
    };
    let resources: Vec<String> =
        pairs.iter().filter(|(key, _)| key == "resource").map(|(_, value)| value.clone()).collect();
    if response_type.is_empty() || code_challenge.is_empty() || code_challenge_method.is_empty() {
        refuse("invalid_request");
    } else if response_type != "code" {
        refuse("unsupported_response_type");
    } else if code_challenge_method != crate::pkce::S256
        || !crate::pkce::is_s256_challenge(&code_challenge)
    {
        refuse("invalid_request");
    } else if resources.len() > 1 {
        refuse("invalid_target");
    } else if crate::scope::validate_scope(&scope).is_err() {
        refuse("invalid_scope");
    }
    Ok(AuthorizationParams {
        client_id: client_id.to_owned(),
        redirect_uri: redirect_uri.to_owned(),
        response_type,
        code_challenge,
        code_challenge_method,
        resources,
        scope,
        state,
        response_mode,
        problem,
    })
}

impl AuthorizationParams {
    /// The resource to ask for: the one given, or the configured default
    /// when the client omitted it.
    #[must_use]
    pub fn resources_or_default<'a>(&'a self, config: &'a OAuthConfig) -> Vec<&'a str> {
        if self.resources.is_empty() {
            vec![config.default_resource()]
        } else {
            self.resources.iter().map(String::as_str).collect()
        }
    }
}

/// Asks Strongroom whether the request may proceed.
///
/// # Errors
///
/// Strongroom's refusal, for [`decide`].
pub async fn check<T: Transport>(
    client: &ServiceClient<T>,
    config: &OAuthConfig,
    params: &AuthorizationParams,
) -> Result<Result<Approval, CheckRefusal>, ServiceError> {
    let resources = params.resources_or_default(config);
    let request = AuthorizationCheck {
        client_id: &params.client_id,
        response_type: &params.response_type,
        redirect_uri: &params.redirect_uri,
        resource: Resources(&resources),
        code_challenge: &params.code_challenge,
        code_challenge_method: &params.code_challenge_method,
        scope: &params.scope,
    };
    client.check_authorization(&request).await
}

/// The outcome of a parsed request and Strongroom's verdict on it.
///
/// A redirect only ever goes to a URI Strongroom returned after matching it
/// against the client's registration: the approval's, or a refusal's
/// `redirect_uri`. A refusal without one is a local error page, whatever its
/// reason, and so is anything this adapter found wrong before Strongroom
/// vouched for the client and its redirect URI.
#[must_use]
pub fn decide(
    config: &OAuthConfig,
    params: &AuthorizationParams,
    verdict: Result<Result<Approval, CheckRefusal>, ServiceError>,
) -> Decision {
    let back = |redirect_uri: &str, error: &str| {
        Decision::Redirect(redirect_back(
            redirect_uri,
            params.response_mode,
            &[("error", error)],
            params.state.as_deref(),
            config.issuer(),
        ))
    };
    let approval = match verdict {
        Err(_) => return Decision::Local(LocalError::Unavailable),
        Ok(Err(refusal)) => {
            let Some(redirect_uri) = refusal.redirect_uri.as_deref() else {
                return Decision::Local(match refusal.reason.as_deref() {
                    Some("unknown_client") => LocalError::UnknownClient,
                    Some("redirect_mismatch") => LocalError::RedirectMismatch,
                    _ => LocalError::InvalidRequest,
                });
            };
            return back(redirect_uri, params.problem.unwrap_or_else(|| oauth_error(&refusal)));
        }
        Ok(Ok(approval)) => approval,
    };
    if let Some(problem) = params.problem {
        return back(&approval.redirect_uri, problem);
    }
    let resources = params.resources_or_default(config);
    let [resource] = resources.as_slice() else {
        return back(&approval.redirect_uri, "invalid_target");
    };
    let Some(allowed) = config.allowed_scopes(resource) else {
        return back(&approval.redirect_uri, "invalid_target");
    };
    // The allowlist is a ceiling: an omitted or empty scope gets the
    // resource's default, and without one the request is refused.
    let scope = if params.scope.is_empty() {
        let Some(default) = config.default_scopes(resource) else {
            return back(&approval.redirect_uri, "invalid_scope");
        };
        default
    } else {
        params.scope.clone()
    };
    if !crate::scope::scope_tokens(&scope).all(|token| allowed.iter().any(|ok| ok == token)) {
        return back(&approval.redirect_uri, "invalid_scope");
    }
    Decision::Consent(ValidatedAuthorization {
        client_id: params.client_id.clone(),
        redirect_uri: approval.redirect_uri,
        resource: (*resource).to_owned(),
        code_challenge: params.code_challenge.clone(),
        scope,
        state: params.state.clone(),
        response_mode: params.response_mode,
        client_name: approval.client_name,
        client_origin: approval.client_origin,
    })
}

/// The OAuth error a refusal is sent back as.
fn oauth_error(refusal: &CheckRefusal) -> &'static str {
    match (refusal.error.as_str(), refusal.reason.as_deref()) {
        ("invalid_target", _) => "invalid_target",
        (_, Some("unsupported_response_type")) => "unsupported_response_type",
        (_, Some("invalid_scope")) => "invalid_scope",
        _ => "invalid_request",
    }
}

/// The whole authorization endpoint, up to the consent page.
pub async fn authorize<T: Transport>(
    client: &ServiceClient<T>,
    config: &OAuthConfig,
    query: &str,
) -> Decision {
    let params = match parse(query) {
        Ok(params) => params,
        Err(local) => return Decision::Local(local),
    };
    let verdict = check(client, config, &params).await;
    decide(config, &params, verdict)
}

/// `redirect_uri` with `params`, then `state` when the client sent one, then
/// `iss` (RFC 9207).
///
/// Appended to whatever query it already has in [`ResponseMode::Query`], or
/// as its fragment in [`ResponseMode::Fragment`] (a registered redirect URI
/// never has one).
#[must_use]
pub fn redirect_back(
    redirect_uri: &str,
    mode: ResponseMode,
    params: &[(&str, &str)],
    state: Option<&str>,
    issuer: &str,
) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in params {
        query.append_pair(name, value);
    }
    if let Some(state) = state {
        query.append_pair("state", state);
    }
    query.append_pair("iss", issuer);
    let separator = match mode {
        ResponseMode::Fragment => '#',
        ResponseMode::Query if redirect_uri.contains('?') => '&',
        ResponseMode::Query => '?',
    };
    format!("{redirect_uri}{separator}{}", query.finish())
}
