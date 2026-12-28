//! The framework-neutral OAuth 2.1 adapter: everything an application serves
//! on the wire while Strongroom keeps the grants.
//!
//! - discovery documents ([`OAuthConfig::authorization_server_metadata`],
//!   [`OAuthConfig::protected_resource_metadata`]);
//! - dynamic client registration ([`registration`]);
//! - the authorization endpoint ([`authorize`]): parsing, Strongroom's check,
//!   and the three outcomes (consent, a local error page, a redirect back);
//! - authorization transactions ([`transaction`]) with an atomic consume;
//! - the token endpoint ([`token`]): parsing and the mapping of Strongroom's
//!   answers to OAuth errors;
//! - the protected resource ([`bearer`]): bearer extraction, introspection and
//!   the `WWW-Authenticate` challenges.
//!
//! Every rule (redirect URIs, PKCE, resources, scopes) is the shared one of
//! this crate's rule modules; nothing here re-implements it. Answers are
//! [`HttpAnswer`] values that any framework can turn into a response.

use std::time::Duration;

use serde_json::json;

pub mod authorize;
pub mod bearer;
pub mod metadata_document;
pub mod registration;
pub mod revocation;
pub mod token;
pub mod transaction;

/// RFC 8414 metadata path.
pub const AUTHORIZATION_SERVER_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
/// RFC 9728 metadata path prefix; the resource's path follows it.
pub const PROTECTED_RESOURCE_METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
/// Endpoint paths under the issuer.
pub const AUTHORIZE_PATH: &str = "/oauth/authorize";
pub const TOKEN_PATH: &str = "/oauth/token";
pub const REGISTER_PATH: &str = "/oauth/register";
pub const REVOKE_PATH: &str = "/oauth/revoke";

/// What the application serves OAuth for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthConfig {
    issuer: String,
    resources: Vec<String>,
    scopes_supported: Vec<String>,
    /// For each resource, in order, the scopes a client may ask for it.
    resource_scopes: Vec<Vec<String>>,
    /// For each resource, in order, what an omitted or empty scope means,
    /// when configured.
    resource_defaults: Vec<Option<Vec<String>>>,
    /// Whether discovery says clients may be named by a metadata document.
    client_id_metadata_documents: bool,
}

/// Why a configuration was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("the issuer must be a canonical https URI without query or fragment")]
    Issuer,
    #[error("resources must be 1 to 16 canonical https URIs, each once")]
    Resources,
    #[error("scopes must be distinct RFC 6749 scope tokens")]
    Scopes,
    #[error("a resource's scopes must be supported scopes of a listed resource")]
    ResourceScopes,
}

impl OAuthConfig {
    /// The issuer (`https://rog.usaid.com`), the resources it protects (the
    /// first is the default for a client that omits `resource`) and the
    /// scopes it advertises.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming what is not canonical.
    pub fn new(
        issuer: impl Into<String>,
        resources: impl IntoIterator<Item = String>,
        scopes_supported: impl IntoIterator<Item = String>,
    ) -> Result<Self, ConfigError> {
        let issuer = issuer.into();
        crate::resource::validate_resource(&issuer).map_err(|_| ConfigError::Issuer)?;
        let resources: Vec<String> = resources.into_iter().collect();
        let distinct = resources.iter().enumerate().all(|(i, r)| !resources[..i].contains(r));
        let valid = (1..=16).contains(&resources.len())
            && distinct
            && resources.iter().all(|resource| crate::resource::is_canonical_resource(resource));
        valid.then_some(()).ok_or(ConfigError::Resources)?;
        let scopes_supported: Vec<String> = scopes_supported.into_iter().collect();
        crate::scope::validate_scope(&scopes_supported.join(" "))
            .map_err(|_| ConfigError::Scopes)?;
        let resource_scopes = vec![scopes_supported.clone(); resources.len()];
        let resource_defaults = vec![None; resources.len()];
        Ok(Self {
            issuer,
            resources,
            scopes_supported,
            resource_scopes,
            resource_defaults,
            client_id_metadata_documents: false,
        })
    }

    /// Advertises Client ID Metadata Documents in discovery
    /// (`client_id_metadata_document_supported`), for a namespace whose
    /// Strongroom has `client_id_metadata_documents = true`.
    ///
    /// The application decides nothing else about them: a URL-form
    /// `client_id` goes to Strongroom like any other, and Strongroom fetches
    /// the document. Advertise it only where Strongroom accepts them, or
    /// clients that believe the discovery document are refused as unknown.
    #[must_use]
    pub const fn with_client_id_metadata_documents(mut self) -> Self {
        self.client_id_metadata_documents = true;
        self
    }

    /// Restricts what a client may ask for `resource` to `scopes`, a subset
    /// of the supported scopes: a ceiling, never a default. Without it, a
    /// resource allows them all.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ResourceScopes`] for an unlisted resource, a scope that
    /// is not supported or repeated, or a configured default it would no
    /// longer allow.
    pub fn with_resource_scopes(
        mut self,
        resource: &str,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, ConfigError> {
        let index = self
            .resources
            .iter()
            .position(|listed| listed == resource)
            .ok_or(ConfigError::ResourceScopes)?;
        let scopes: Vec<String> = scopes.into_iter().collect();
        let valid = crate::scope::validate_scope(&scopes.join(" ")).is_ok()
            && scopes.iter().all(|scope| self.scopes_supported.contains(scope));
        let keeps_default = self.resource_defaults[index]
            .as_ref()
            .is_none_or(|default| default.iter().all(|scope| scopes.contains(scope)));
        (valid && keeps_default).then_some(()).ok_or(ConfigError::ResourceScopes)?;
        self.resource_scopes[index] = scopes;
        Ok(self)
    }

    /// What a client that omits `scope` (or sends it empty) gets for
    /// `resource`: `scopes`, a non-empty subset of what the resource allows.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ResourceScopes`] for an unlisted resource, or a default
    /// that is empty, repeated or not allowed for it.
    pub fn with_resource_default_scopes(
        mut self,
        resource: &str,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, ConfigError> {
        let index = self
            .resources
            .iter()
            .position(|listed| listed == resource)
            .ok_or(ConfigError::ResourceScopes)?;
        let scopes: Vec<String> = scopes.into_iter().collect();
        let valid = !scopes.is_empty()
            && crate::scope::validate_scope(&scopes.join(" ")).is_ok()
            && scopes.iter().all(|scope| self.resource_scopes[index].contains(scope));
        valid.then_some(()).ok_or(ConfigError::ResourceScopes)?;
        self.resource_defaults[index] = Some(scopes);
        Ok(self)
    }

    /// What an omitted or empty scope means for `resource`: its configured
    /// default, or, when none is configured, its allowed set if that holds
    /// exactly one scope. `None` otherwise (and for an unlisted resource): the
    /// request is refused with `invalid_scope`.
    #[must_use]
    pub fn default_scopes(&self, resource: &str) -> Option<String> {
        let index = self.resources.iter().position(|listed| listed == resource)?;
        match (&self.resource_defaults[index], self.resource_scopes[index].as_slice()) {
            (Some(default), _) => Some(default.join(" ")),
            (None, [only]) => Some(only.clone()),
            (None, _) => None,
        }
    }

    /// The scopes a client may ask for `resource`; `None` for an unlisted one.
    #[must_use]
    pub fn allowed_scopes(&self, resource: &str) -> Option<&[String]> {
        self.resources
            .iter()
            .position(|listed| listed == resource)
            .map(|index| self.resource_scopes[index].as_slice())
    }

    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    #[must_use]
    pub fn resources(&self) -> &[String] {
        &self.resources
    }

    /// The resource a client that omits `resource` at authorization gets: a
    /// compatibility extension (MCP requires clients to send it).
    #[must_use]
    pub fn default_resource(&self) -> &str {
        &self.resources[0]
    }

    /// `issuer` + `path`.
    #[must_use]
    pub fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.issuer.trim_end_matches('/'))
    }

    /// RFC 8414 authorization server metadata.
    #[must_use]
    pub fn authorization_server_metadata(&self) -> serde_json::Value {
        let mut metadata = json!({
            "issuer": self.issuer,
            "authorization_endpoint": self.endpoint(AUTHORIZE_PATH),
            "token_endpoint": self.endpoint(TOKEN_PATH),
            "registration_endpoint": self.endpoint(REGISTER_PATH),
            "revocation_endpoint": self.endpoint(REVOKE_PATH),
            "revocation_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": self.scopes_supported,
            "response_types_supported": ["code"],
            "response_modes_supported": authorize::ResponseMode::SUPPORTED,
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": [crate::pkce::S256],
            "token_endpoint_auth_methods_supported": ["none"],
            "authorization_response_iss_parameter_supported": true,
        });
        if self.client_id_metadata_documents {
            metadata["client_id_metadata_document_supported"] = json!(true);
        }
        metadata
    }

    /// RFC 9728 protected resource metadata for one of the resources; `None`
    /// for any other.
    #[must_use]
    pub fn protected_resource_metadata(&self, resource: &str) -> Option<serde_json::Value> {
        self.allowed_scopes(resource).map(|scopes| {
            json!({
                "resource": resource,
                "authorization_servers": [self.issuer],
                "scopes_supported": scopes,
                "bearer_methods_supported": ["header"],
            })
        })
    }

    /// The path (on the resource's host) of a resource's metadata document:
    /// the well-known prefix, then the resource's own path.
    #[must_use]
    pub fn protected_resource_metadata_path(resource: &str) -> String {
        Self::metadata_location(resource, false)
    }

    /// The absolute URL of a resource's metadata document, for the
    /// `resource_metadata` parameter of a challenge.
    #[must_use]
    pub fn resource_metadata_url(resource: &str) -> String {
        Self::metadata_location(resource, true)
    }

    fn metadata_location(resource: &str, absolute: bool) -> String {
        let Ok(url) = url::Url::parse(resource) else {
            return PROTECTED_RESOURCE_METADATA_PATH.to_owned();
        };
        let origin = if absolute { url.origin().ascii_serialization() } else { String::new() };
        let path = if url.path() == "/" { "" } else { url.path() };
        [origin.as_str(), PROTECTED_RESOURCE_METADATA_PATH, path].concat()
    }
}

/// A framework-neutral answer: status, headers and body. Bodies carry tokens
/// and `Location` carries codes, so `Debug` shows only the status, the header
/// names and the body's length.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpAnswer {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: String,
}

impl std::fmt::Debug for HttpAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| *name).collect();
        f.debug_struct("HttpAnswer")
            .field("status", &self.status)
            .field("headers", &names)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl HttpAnswer {
    /// A JSON answer, never cached (OAuth requires it of token answers).
    #[must_use]
    pub fn json(status: u16, body: &serde_json::Value) -> Self {
        Self {
            status,
            headers: vec![
                ("content-type", "application/json".to_owned()),
                ("cache-control", "no-store".to_owned()),
                ("pragma", "no-cache".to_owned()),
            ],
            body: body.to_string(),
        }
    }

    /// A `302` to `location`, never cached.
    #[must_use]
    pub fn redirect(location: String) -> Self {
        Self {
            status: 302,
            headers: vec![("location", location), ("cache-control", "no-store".to_owned())],
            body: String::new(),
        }
    }

    /// The value of header `name`, when set.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// An OAuth error answer: `{"error": <code>}` with its status, and
/// `Retry-After` when retrying may help. Never carries account state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OAuthError {
    pub status: u16,
    pub error: &'static str,
    pub description: Option<&'static str>,
    pub retry_after: Option<Duration>,
}

impl OAuthError {
    #[must_use]
    pub const fn new(status: u16, error: &'static str) -> Self {
        Self { status, error, description: None, retry_after: None }
    }

    #[must_use]
    pub const fn described(mut self, description: &'static str) -> Self {
        self.description = Some(description);
        self
    }

    #[must_use]
    pub const fn invalid_request() -> Self {
        Self::new(400, "invalid_request")
    }

    /// The answer to send.
    #[must_use]
    pub fn answer(&self) -> HttpAnswer {
        let mut body = json!({ "error": self.error });
        if let Some(description) = self.description {
            body["error_description"] = description.into();
        }
        let mut answer = HttpAnswer::json(self.status, &body);
        if let Some(wait) = self.retry_after {
            let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            answer.headers.push(("retry-after", seconds.max(1).to_string()));
        }
        answer
    }
}

/// Strongroom busy or unreachable: fail closed, retry later.
const fn unavailable(retry_after: Duration) -> OAuthError {
    OAuthError {
        status: 503,
        error: "temporarily_unavailable",
        description: None,
        retry_after: Some(retry_after),
    }
}

/// Splits `application/x-www-form-urlencoded` input into pairs, keeping order.
pub(crate) fn pairs(input: &str) -> Vec<(String, String)> {
    url::form_urlencoded::parse(input.as_bytes()).into_owned().collect()
}

/// The single value of `name`: `Ok(None)` when absent, `Err(())` when repeated.
pub(crate) fn single<'a>(pairs: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = pairs.iter().filter(|(key, _)| key == name).map(|(_, value)| value.as_str());
    match (values.next(), values.next()) {
        (value, None) => Ok(value),
        (Some(_), Some(_)) => Err(()),
        (None, Some(_)) => unreachable!("a second value implies a first"),
    }
}

/// A public client's form body to the token or revocation endpoint.
struct ClientForm(Vec<(String, String)>);

impl ClientForm {
    /// `invalid_request` unless UTF-8; `invalid_client` for a client secret:
    /// only public clients exist.
    fn parse(body: &[u8]) -> Result<Self, OAuthError> {
        let input = std::str::from_utf8(body).map_err(|_| OAuthError::invalid_request())?;
        let form = Self(pairs(input));
        if form.one("client_secret")?.is_some() {
            return Err(OAuthError::new(401, "invalid_client")
                .described("only public clients are supported"));
        }
        Ok(form)
    }

    /// The value of `name`, if any; a repeated one is `invalid_request`.
    fn one(&self, name: &str) -> Result<Option<&str>, OAuthError> {
        single(&self.0, name).map_err(|()| OAuthError::invalid_request())
    }

    /// The one non-empty value of `name`, or `invalid_request`.
    fn required(&self, name: &str) -> Result<&str, OAuthError> {
        self.one(name)?.filter(|value| !value.is_empty()).ok_or_else(OAuthError::invalid_request)
    }

    /// Every value of `name`, in order.
    fn all(&self, name: &str) -> Vec<String> {
        self.0.iter().filter(|(key, _)| key == name).map(|(_, value)| value.clone()).collect()
    }
}

#[cfg(test)]
mod tests;
