//! Named adapter account mappings and explicit authentication boundaries.
//! Table names are metadata, never kernel SQL or permission to create tables.

use std::collections::BTreeMap;

use serde::Deserialize;
use uuid::Uuid;

use super::{ConfigError, SchemaName, invalid};
use crate::auth::session::SessionScope;

/// Omitted/empty retains the legacy single-scope endpoints.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct AccountsConfig(BTreeMap<String, AccountConfig>);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    /// Allowlisted application-adapter table; Strongroom never queries it.
    pub table: AdapterTable,
    /// Future registration policy only; no registration route exists yet.
    #[serde(default)]
    pub register: bool,
    /// Trusted namespace binding, not taken from a login request.
    pub org_id: Uuid,
    pub app_id: Uuid,
}

/// A plain adapter table identifier, not SQL, a path or a schema-qualified name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct AdapterTable(SchemaName);

impl TryFrom<String> for AdapterTable {
    type Error = ConfigError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        SchemaName::new(value).map(Self).map_err(|_| {
            invalid("accounts.table", "must be a plain lowercase adapter table identifier")
        })
    }
}

impl AdapterTable {
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl AccountConfig {
    #[must_use]
    pub const fn scope(&self) -> SessionScope {
        SessionScope { org_id: self.org_id, app_id: self.app_id }
    }
}

impl AccountsConfig {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn get(&self, namespace: &str) -> Option<&AccountConfig> {
        self.0.get(namespace)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &AccountConfig)> {
        self.0.iter().map(|(name, account)| (name.as_str(), account))
    }

    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        if self.0.len() > 16 {
            return Err(invalid("accounts", "must contain at most 16 namespaces"));
        }
        for (name, account) in &self.0 {
            if name.is_empty()
                || name.len() > 32
                || !name.as_bytes()[0].is_ascii_lowercase()
                || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(invalid(
                    "accounts",
                    "namespace must match [a-z][a-z0-9_]* (max 32 bytes)",
                ));
            }
            if account.org_id.is_nil() || account.app_id.is_nil() {
                return Err(invalid(
                    "accounts",
                    "org_id and app_id must be explicit non-nil UUIDs",
                ));
            }
            // Isolation rather than aliases: org-local identity lookup and
            // provisioning must not silently share users/admins by email.
            if self.0.iter().any(|(other_name, other)| {
                other_name != name
                    && (other.org_id == account.org_id
                        || other.app_id == account.app_id
                        || other.table == account.table)
            }) {
                return Err(invalid(
                    "accounts",
                    "namespaces must have distinct orgs, apps and adapter tables",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
