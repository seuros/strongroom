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
    pub name: String,
    pub issuer: Option<String>,
    pub issuer_template: Option<String>,
    #[serde(default)]
    pub allowed_tenants: Vec<Uuid>,
    pub audiences: Vec<String>,
    pub algorithms: Vec<OidcAlgorithm>,
    #[serde(default)]
    pub clock_skew_seconds: u16,
    #[serde(default)]
    pub allow_signup: bool,
    pub jwks_uri: Option<String>,
    pub jwks_file: Option<PathBuf>,
}

impl OidcConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        let mut names = HashSet::new();
        for provider in &self.providers {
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
            if !issuer_valid
                || !names.insert(&provider.name)
                || !bounded(&provider.name)
                || provider.audiences.is_empty()
                || provider.audiences.iter().any(|value| !bounded(value))
                || provider.algorithms.is_empty()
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
