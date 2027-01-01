//! Per-account relying-party and browser-origin policy.

use std::collections::BTreeMap;

use serde::Deserialize;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    AttestationCaList, AttestationCaListBuilder, Webauthn, WebauthnBuilder,
};

use super::{ConfigError, invalid};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyConfig {
    pub rp_id: String,
    pub rp_name: String,
    pub origins: Vec<Url>,
    #[serde(default)]
    pub allow_insecure_localhost: bool,
    /// When not empty, a registration must be attested as one of these.
    #[serde(default)]
    pub authenticators: Vec<Authenticator>,
}

/// One authenticator model a namespace accepts, and the root that vouches
/// for it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authenticator {
    /// Shown on a "your keys" page.
    pub name: String,
    pub aaguid: Uuid,
    /// The manufacturer's attestation root certificate, PEM.
    pub ca_pem: String,
}

impl PasskeyConfig {
    /// Builds the relying party using exact, validated browser origins.
    ///
    /// # Errors
    ///
    /// Rejects malformed RP settings and origins outside the RP domain.
    pub fn build(&self) -> Result<Webauthn, ConfigError> {
        let bad = || invalid("accounts.webauthn", "invalid relying party or origin");
        let (first, others) = self.origins.split_first().ok_or_else(bad)?;
        if self.rp_name.trim().is_empty()
            || self.rp_name.len() > 128
            || self.origins.len() > 16
            || self.rp_id.ends_with('.')
        {
            return Err(bad());
        }
        for origin in &self.origins {
            let host = origin.domain().ok_or_else(bad)?;
            if !(host == self.rp_id
                || host.strip_suffix(&self.rp_id).is_some_and(|s| s.ends_with('.')))
                || !(origin.scheme() == "https"
                    || (origin.scheme() == "http"
                        && host == "localhost"
                        && self.allow_insecure_localhost))
                || !origin.username().is_empty()
                || origin.password().is_some()
                || origin.path() != "/"
                || origin.query().is_some()
                || origin.fragment().is_some()
            {
                return Err(bad());
            }
        }
        let mut builder = WebauthnBuilder::new(&self.rp_id, first)
            .map_err(|_| bad())?
            .rp_name(&self.rp_name)
            .timeout(std::time::Duration::from_secs(300));
        for origin in others {
            builder = builder.append_allowed_origin(origin);
        }
        builder.build().map_err(|_| bad())
    }

    /// The roots and models a registration must be attested by, or `None`
    /// when the namespace accepts any authenticator.
    ///
    /// # Errors
    ///
    /// Rejects a blank or oversized name, a repeated AAGUID, more than 64
    /// models and a certificate that does not parse.
    pub fn attestation(&self) -> Result<Option<AttestationCaList>, ConfigError> {
        let bad = || invalid("accounts.webauthn.authenticators", "invalid name, AAGUID or CA");
        if self.authenticators.is_empty() {
            return Ok(None);
        }
        if self.authenticators.len() > 64 || self.models().len() != self.authenticators.len() {
            return Err(bad());
        }
        let mut list = AttestationCaListBuilder::new();
        for model in &self.authenticators {
            if model.name.trim().is_empty() || model.name.len() > 128 || model.aaguid.is_nil() {
                return Err(bad());
            }
            list.insert_device_pem(
                model.ca_pem.as_bytes(),
                model.aaguid,
                model.name.clone(),
                BTreeMap::new(),
            )
            .map_err(|_| bad())?;
        }
        Ok(Some(list.build()))
    }

    /// The accepted models' names, by AAGUID.
    #[must_use]
    pub fn models(&self) -> BTreeMap<Uuid, &str> {
        self.authenticators.iter().map(|model| (model.aaguid, model.name.as_str())).collect()
    }
}

#[cfg(test)]
mod tests;
