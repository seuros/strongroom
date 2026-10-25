//! Validated browser origins. No wildcard, path, credentials or opaque origin;
//! plain HTTP only on loopback.

use super::{ConfigError, invalid};
use serde::Deserialize;
use url::{Host, Url};

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BrowserConfig {
    /// Exact trusted frontend origins; empty means browser access is denied.
    pub allowed_origins: Vec<BrowserOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct BrowserOrigin(String);

impl BrowserOrigin {
    /// Validates and canonicalizes an HTTPS origin (HTTP is loopback-only).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] for non-origin URLs or unsafe schemes.
    pub fn new(value: &str) -> Result<Self, ConfigError> {
        let error = || {
            invalid(
                "browser.allowed_origins",
                "must contain exact HTTPS origins (HTTP only on loopback)",
            )
        };
        if value.len() > 2048
            || value
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'\\')
        {
            return Err(error());
        }
        let url = Url::parse(value).map_err(|_| error())?;
        if !web_url(value, &url)
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(error());
        }
        Ok(Self(url.origin().ascii_serialization()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// HTTPS, or HTTP on a loopback host, with a real host and no credentials.
fn web_url(value: &str, url: &Url) -> bool {
    let local = match url.host() {
        Some(Host::Domain(host)) => host == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    (url.scheme() == "https" || (url.scheme() == "http" && local))
        && url.host_str().is_some_and(|host| !host.contains('*'))
        && !value.contains('@')
        && url.username().is_empty()
        && url.password().is_none()
}

#[cfg(test)]
mod tests;

impl TryFrom<String> for BrowserOrigin {
    type Error = ConfigError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl BrowserConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.allowed_origins.len() > 32
            || self
                .allowed_origins
                .iter()
                .enumerate()
                .any(|(index, origin)| self.allowed_origins[..index].contains(origin))
        {
            return Err(invalid(
                "browser.allowed_origins",
                "must contain at most 32 distinct origins",
            ));
        }
        Ok(())
    }
}
