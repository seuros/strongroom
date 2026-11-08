//! Audience tokens: short-lived signed assertions of a live session, for
//! services that verify them offline against the published key set.

use std::collections::BTreeMap;
use std::ffi::OsString;

use serde::Deserialize;
use zeroize::Zeroizing;

use super::accounts::is_env_name;
use super::{AccountsConfig, ConfigError, invalid};
use crate::auth::audience_token::{SigningKey, TokenKeys};

/// `[tokens]`: who signs, with which keys, for which audiences.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokensConfig {
    /// The `iss` claim: a stable `https` URI naming this kernel.
    pub issuer: String,
    /// Environment variable holding the Ed25519 PKCS#8 PEM key that signs.
    pub signing_key_env: String,
    /// Environment variable holding the key that signed before the last
    /// rotation. Only its public half is kept, and published, so tokens it
    /// signed keep verifying until they expire.
    #[serde(default)]
    pub previous_key_env: Option<String>,
    /// Audience name to what it may receive.
    pub audiences: BTreeMap<String, AudienceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudienceConfig {
    /// Named namespaces whose sessions may mint tokens for this audience.
    pub namespaces: Box<[String]>,
    /// Token lifetime; never longer than the session it was minted from.
    #[serde(default)]
    pub ttl_seconds: TokenTtl,
}

/// Seconds an audience token lives: 60 to 3600.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "u16")]
pub struct TokenTtl(u16);

impl TokenTtl {
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0 as i64
    }
}

impl Default for TokenTtl {
    fn default() -> Self {
        Self(600)
    }
}

impl TryFrom<u16> for TokenTtl {
    type Error = ConfigError;

    fn try_from(seconds: u16) -> Result<Self, Self::Error> {
        (60..=3600)
            .contains(&seconds)
            .ok_or(invalid("tokens.audiences.ttl_seconds", "must be between 60 and 3600"))?;
        Ok(Self(seconds))
    }
}

impl TokensConfig {
    pub(super) fn validate(&self, accounts: &AccountsConfig) -> Result<(), ConfigError> {
        valid_issuer(&self.issuer)
            .ok_or(invalid("tokens.issuer", "must be a URI of at most 255 bytes; a web issuer must be https (http only on loopback), without query, fragment or credentials"))?;
        is_env_name(&self.signing_key_env).ok_or(invalid(
            "tokens.signing_key_env",
            "must be an environment variable name: [A-Z_][A-Z0-9_]*, at most 128 bytes",
        ))?;
        if let Some(previous) = &self.previous_key_env {
            is_env_name(previous).ok_or(invalid(
                "tokens.previous_key_env",
                "must be an environment variable name: [A-Z_][A-Z0-9_]*, at most 128 bytes",
            ))?;
            (*previous != self.signing_key_env)
                .ok_or(invalid("tokens.previous_key_env", "must differ from `signing_key_env`"))?;
        }
        (!self.audiences.is_empty())
            .ok_or(invalid("tokens.audiences", "must name at least one audience"))?;
        (self.audiences.len() <= 16)
            .ok_or(invalid("tokens.audiences", "must name at most 16 audiences"))?;
        for (name, audience) in &self.audiences {
            valid_audience(name).ok_or(invalid(
                "tokens.audiences",
                "names must match [a-z][a-z0-9._-]* (max 64 bytes)",
            ))?;
            (!audience.namespaces.is_empty()).ok_or(invalid(
                "tokens.audiences.namespaces",
                "must name at least one namespace",
            ))?;
            for (index, namespace) in audience.namespaces.iter().enumerate() {
                accounts.iter().any(|(account, _)| account == namespace).ok_or(invalid(
                    "tokens.audiences.namespaces",
                    "must name namespaces configured under [accounts]",
                ))?;
                (!audience.namespaces[..index].contains(namespace))
                    .ok_or(invalid("tokens.audiences.namespaces", "must not repeat a namespace"))?;
            }
        }
        Ok(())
    }

    /// The variables [`Self::keys`] reads, for removal from the environment.
    pub fn key_vars(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.signing_key_env.as_str()).chain(self.previous_key_env.as_deref())
    }

    /// Reads and parses the keys. Errors name the variable, never its value.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::TokenKey`] when a variable is missing, not
    /// UTF-8, or not an Ed25519 PKCS#8 PEM key.
    pub fn keys(&self, env: impl Fn(&str) -> Option<OsString>) -> Result<TokenKeys, ConfigError> {
        let read = |variable: &str| -> Result<SigningKey, ConfigError> {
            let refuse = |reason| ConfigError::TokenKey { variable: variable.to_owned(), reason };
            let value = Zeroizing::new(
                env(variable)
                    .ok_or_else(|| refuse("is not set"))?
                    .into_string()
                    .map_err(|_| refuse("must be valid UTF-8"))?,
            );
            SigningKey::from_pem(&value).map_err(|_| refuse("must hold an Ed25519 PKCS#8 PEM key"))
        };
        let current = read(&self.signing_key_env)?;
        let previous = self.previous_key_env.as_deref().map(read).transpose()?;
        if let Some(previous) = &previous {
            (previous.kid() != current.kid()).ok_or_else(|| ConfigError::TokenKey {
                variable: self.previous_key_env.clone().unwrap_or_default(),
                reason: "holds the same key as `signing_key_env`",
            })?;
        }
        Ok(TokenKeys::new(current, previous))
    }
}

fn valid_audience(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.len() <= 64
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(b))
}

/// A URI (`scheme:` then visible ASCII, at most 255 bytes), as the binding
/// issuer adapters already use. A web issuer must be `https` (`http` only on
/// loopback), without query, fragment or credentials.
fn valid_issuer(issuer: &str) -> bool {
    let Some((scheme, rest)) = issuer.split_once(':') else {
        return false;
    };
    let well_formed = issuer.len() <= 255
        && !rest.is_empty()
        && scheme.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && scheme
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b))
        && rest.bytes().all(|b| b.is_ascii_graphic());
    if !well_formed {
        return false;
    }
    if scheme != "http" && scheme != "https" {
        return true;
    }
    let Ok(url) = url::Url::parse(issuer) else {
        return false;
    };
    let loopback = match url.host() {
        Some(url::Host::Domain(name)) => name == "localhost",
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => return false,
    };
    (scheme == "https" || loopback)
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}
