//! Trusted `OpenID` Connect provider policy.

use std::collections::HashSet;
use std::path::PathBuf;

use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use super::{ConfigError, invalid};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum OidcAlgorithm {
    RS256,
    ES256,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    #[serde(default)]
    pub providers: Vec<OidcProvider>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProvider {
    pub oauth_profile: Option<OAuthProfile>,
    pub name: String,
    pub issuer: Option<String>,
    pub issuer_template: Option<String>,
    #[serde(default)]
    pub allowed_tenants: Vec<Uuid>,
    #[serde(default)]
    pub audiences: Vec<String>,
    #[serde(default)]
    pub algorithms: Vec<OidcAlgorithm>,
    #[serde(default)]
    pub clock_skew_seconds: u16,
    #[serde(default)]
    pub allow_signup: bool,
    pub jwks_uri: Option<String>,
    pub jwks_file: Option<PathBuf>,
    pub authorization_code: Option<AuthorizationCode>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationCode {
    pub client_id: String,
    pub client_secret_file: PathBuf,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OAuthProfile {
    GitHub,
    Discord,
}

impl OAuthProfile {
    #[must_use]
    pub const fn namespace(self) -> &'static str {
        match self {
            Self::GitHub => "oauth:github",
            Self::Discord => "oauth:discord",
        }
    }
}

impl AuthorizationCode {
    /// Read a bounded, single-line secret, allowing a final newline.
    ///
    /// # Errors
    /// Returns an opaque configuration error for unreadable or invalid files.
    pub fn secret(&self) -> Result<zeroize::Zeroizing<String>, ConfigError> {
        use std::io::Read as _;
        let bad = || invalid("oidc.providers.authorization_code", "invalid client secret file");
        let file = std::fs::File::open(&self.client_secret_file).map_err(|_| bad())?;
        let mut secret = zeroize::Zeroizing::new(String::new());
        file.take(4097).read_to_string(&mut secret).map_err(|_| bad())?;
        if secret.len() > 4096 {
            return Err(bad());
        }
        let len = secret.trim_end_matches(['\r', '\n']).len();
        secret.truncate(len);
        if !bounded(&secret) {
            return Err(bad());
        }
        Ok(secret)
    }

    fn validate(&self, provider: &OidcProvider) -> Result<(), ConfigError> {
        let invalid_entra = provider.issuer_template.is_some()
            && (provider.allowed_tenants.is_empty()
                || provider.allowed_tenants.iter().any(Uuid::is_nil)
                || !self.scopes.iter().any(|s| s == "profile")
                || self.authorization_endpoint.is_some()
                || self.token_endpoint.is_some()
                || !provider.algorithms.contains(&OidcAlgorithm::RS256));
        let valid_client = provider.oauth_profile.map_or_else(
            || {
                provider.audiences == [self.client_id.as_str()]
                    && self.scopes.iter().any(|s| s == "openid")
            },
            |profile| {
                let scope = match profile {
                    OAuthProfile::GitHub => "read:user",
                    OAuthProfile::Discord => "identify",
                };
                self.scopes == [scope]
                    && bounded(&self.client_id)
                    && self.authorization_endpoint.is_none()
                    && self.token_endpoint.is_none()
            },
        );
        if invalid_entra
            || !valid_client
            || [&self.authorization_endpoint, &self.token_endpoint]
                .into_iter()
                .flatten()
                .any(|s| !https(s))
            || !provider.name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || !https(&self.redirect_uri)
            || self.scopes.len() > 32
            || self.scopes.iter().any(|s| !bounded(s) || s.contains(['"', '\\']))
        {
            return Err(invalid(
                "oidc.providers.authorization_code",
                "invalid managed OIDC login policy",
            ));
        }
        self.secret()?;
        Ok(())
    }
}

impl OidcConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        let mut names = HashSet::new();
        let mut callbacks = HashSet::new();
        for provider in &self.providers {
            if let Some(flow) = &provider.authorization_code {
                flow.validate(provider)?;
                if !callbacks.insert(
                    Url::parse(&flow.redirect_uri)
                        .map_err(|_| invalid("oidc.providers", "invalid callback"))?,
                ) {
                    return Err(invalid(
                        "oidc.providers",
                        "use a distinct callback per managed provider",
                    ));
                }
            }
            let issuer_valid = match (&provider.issuer, &provider.issuer_template) {
                (Some(issuer), None) => https(issuer) && provider.allowed_tenants.is_empty(),
                (None, Some(template)) => {
                    // The shared Entra document provides the keys for this template;
                    // never derive a fetch destination from an unverified claim.
                    template == "https://login.microsoftonline.com/{tenantid}/v2.0"
                        && (provider.jwks_uri.is_some() || provider.jwks_file.is_some())
                }
                _ => false,
            };
            let valid_protocol = if provider.oauth_profile.is_some() {
                provider.authorization_code.is_some()
                    && provider.issuer.is_none()
                    && provider.issuer_template.is_none()
                    && provider.allowed_tenants.is_empty()
                    && provider.jwks_uri.is_none()
                    && provider.jwks_file.is_none()
                    && provider.audiences.is_empty()
                    && provider.algorithms.is_empty()
            } else {
                issuer_valid && !provider.audiences.is_empty() && !provider.algorithms.is_empty()
            };
            if !valid_protocol
                || !names.insert(&provider.name)
                || !bounded(&provider.name)
                || provider.audiences.iter().any(|value| !bounded(value))
                || provider.clock_skew_seconds > 120
                || provider.jwks_uri.as_ref().is_some_and(|uri| !https(uri))
                || (provider.jwks_uri.is_some() && provider.jwks_file.is_some())
                || provider.jwks_file.as_ref().is_some_and(|p| p.as_os_str().is_empty())
            {
                return Err(invalid("oidc.providers", "invalid or duplicate provider policy"));
            }
        }
        Ok(())
    }
}

fn bounded(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn https(raw: &str) -> bool {
    !raw.contains('|')
        && Url::parse(raw).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        })
}
