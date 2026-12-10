//! Validated browser origins: exact, or `https://*.<domain>` for its
//! subdomains. No bare wildcard, path, credentials or opaque origin; plain HTTP
//! only on loopback.

use super::{ConfigError, invalid};
use serde::Deserialize;
use url::{Host, Url};

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BrowserConfig {
    /// Trusted frontend origins; empty means browser access is denied.
    pub allowed_origins: Vec<BrowserOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct BrowserOrigin(String);

impl BrowserOrigin {
    /// Validates and canonicalizes an HTTPS origin (HTTP is loopback-only), or
    /// `https://*.<domain>` for every subdomain of a domain of two labels or more.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] for non-origin URLs or unsafe schemes.
    pub fn new(value: &str) -> Result<Self, ConfigError> {
        let error = || {
            invalid(
                "browser.allowed_origins",
                "must contain HTTPS origins or https://*.<domain> (HTTP only on loopback)",
            )
        };
        if value.len() > 2048
            || value
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'\\')
        {
            return Err(error());
        }
        if let Some(rest) = value.strip_prefix(SUBDOMAINS) {
            let url = Url::parse(&format!("https://x.{rest}")).map_err(|_| error())?;
            let exact = Self::new(url.as_str()).map_err(|_| error())?;
            let domain = match url.host() {
                Some(Host::Domain(host)) => host.strip_prefix("x.").ok_or_else(error)?,
                _ => return Err(error()),
            };
            if !domain.contains('.') || domain.split('.').any(str::is_empty) {
                return Err(error());
            }
            let suffix = exact.0.strip_prefix("https://x").ok_or_else(error)?;
            return Ok(Self(format!("https://*{suffix}")));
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

    /// Whether a browser's serialized `Origin` is this origin or, for
    /// `https://*.<domain>`, a subdomain of it (lowercase labels, same port).
    #[must_use]
    pub fn matches(&self, origin: &str) -> bool {
        let Some(suffix) = self.0.strip_prefix("https://*") else {
            return origin == self.0;
        };
        origin.strip_prefix("https://").and_then(|host| host.strip_suffix(suffix)).is_some_and(
            |labels| {
                labels.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                })
            },
        )
    }
}

const SUBDOMAINS: &str = "https://*.";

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
