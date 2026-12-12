//! Named adapter account mappings and explicit authentication boundaries.
//! Table names are metadata, never kernel SQL or permission to create tables.

use std::collections::BTreeMap;
use std::ffi::OsString;

use serde::Deserialize;
use uuid::Uuid;

use zeroize::Zeroizing;

use super::{ConfigError, DelegationConfig, SchemaName, invalid};
use crate::auth::service_key::ServiceKeyDigest;
use crate::auth::session::SessionScope;

/// Omitted/empty retains the legacy single-scope endpoints.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct AccountsConfig(BTreeMap<String, AccountConfig>);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    pub webauthn: Option<super::PasskeyConfig>,
    /// Names of OIDC providers trusted for this namespace.
    #[serde(default)]
    pub oidc_providers: Vec<String>,
    /// Allowlisted application-adapter table; Strongroom never queries it.
    pub table: AdapterTable,
    /// Self-service registration and verification links on the service
    /// listener, and link confirmation on the public one. Needs `service_key_env`.
    #[serde(default)]
    pub register: bool,
    /// The identity kinds `register` creates accounts for: `email`,
    /// `username`, or both. Leaving `email` out refuses addresses.
    #[serde(default)]
    pub register_kinds: RegisterKinds,
    /// Imports of pre-hashed accounts and replacements of their passwords on
    /// the service listener, as `strongroom-admin provision` and
    /// `replace-password` do them. Needs `service_key_env`.
    #[serde(default)]
    pub import: bool,
    /// Trusted namespace binding, not taken from a login request.
    pub org_id: Uuid,
    pub app_id: Uuid,
    /// Environment variable holding this namespace's service key.
    #[serde(default)]
    pub service_key_env: Option<EnvName>,
    /// How long a verification link stays valid.
    #[serde(default)]
    pub verification_ttl_hours: VerificationTtl,
    /// How long a recovery link stays valid.
    #[serde(default)]
    pub recovery_ttl_minutes: RecoveryTtl,
    /// How long an unverified identity may still log in, from its creation.
    #[serde(default)]
    pub unverified_grace_hours: UnverifiedGrace,
    /// `NOTIFY strongroom_events` for this namespace's feed events. Off by
    /// default: NOTIFY serializes notifying commits across the whole server.
    #[serde(default)]
    pub notify_events: bool,
    /// Delegated grants (OAuth custody) on the service listener, which must
    /// then be on loopback. Needs `service_key_env`.
    #[serde(default)]
    pub delegation: Option<DelegationConfig>,
}

/// A plain adapter table identifier, not SQL, a path or a schema-qualified name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct AdapterTable(SchemaName);

/// An environment variable name: `[A-Z_][A-Z0-9_]*`, at most 128 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct EnvName(String);

/// The identity kinds a registering namespace accepts. `["email"]` when
/// omitted, which is what registration was before usernames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub struct RegisterKinds {
    email: bool,
    username: bool,
}

impl RegisterKinds {
    /// Whether a registration of `kind` is served at all.
    #[must_use]
    pub fn accepts(self, kind: &str) -> bool {
        match kind {
            crate::domain::identity::EMAIL_KIND => self.email,
            crate::domain::identity::USERNAME_KIND => self.username,
            _ => false,
        }
    }
}

impl Default for RegisterKinds {
    fn default() -> Self {
        Self { email: true, username: false }
    }
}

impl TryFrom<Vec<String>> for RegisterKinds {
    type Error = ConfigError;

    fn try_from(kinds: Vec<String>) -> Result<Self, Self::Error> {
        let refused = || {
            invalid("accounts.register_kinds", "must list `email`, `username` or both, each once")
        };
        let mut found = Self { email: false, username: false };
        for kind in &kinds {
            let seen = match kind.as_str() {
                crate::domain::identity::EMAIL_KIND => &mut found.email,
                crate::domain::identity::USERNAME_KIND => &mut found.username,
                _ => return Err(refused()),
            };
            (!std::mem::replace(seen, true)).ok_or_else(refused)?;
        }
        (found.email || found.username).ok_or_else(refused)?;
        Ok(found)
    }
}

/// Hours a verification link stays valid: 1 to 720 (30 days).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "u16")]
pub struct VerificationTtl(u16);

/// Minutes a recovery link stays valid: 5 to 1440 (one day).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "u16")]
pub struct RecoveryTtl(u16);

/// Hours an unverified identity may log in and keep its sessions after its
/// creation: 0 (never) to 8760 (one year). Verified identities are unaffected.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "u16")]
pub struct UnverifiedGrace(u16);

/// Each namespace's service key digest, read from its environment at boot.
#[derive(Debug, Default, Clone)]
pub struct ServiceKeys(BTreeMap<String, ServiceKeyDigest>);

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

impl TryFrom<String> for EnvName {
    type Error = ConfigError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        is_env_name(&value).ok_or(invalid(
            "accounts.service_key_env",
            "must be an environment variable name: [A-Z_][A-Z0-9_]*, at most 128 bytes",
        ))?;
        Ok(Self(value))
    }
}

/// `[A-Z_][A-Z0-9_]*`, at most 128 bytes.
pub(super) fn is_env_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.first().is_some_and(|b| b.is_ascii_uppercase() || *b == b'_')
        && bytes.len() <= 128
        && bytes.iter().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

impl EnvName {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl VerificationTtl {
    #[must_use]
    pub const fn hours(self) -> u16 {
        self.0
    }

    /// Lifetime in seconds, as bound to Postgres `bigint` parameters.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0 as i64 * 3600
    }
}

impl Default for VerificationTtl {
    fn default() -> Self {
        Self(72)
    }
}

impl TryFrom<u16> for VerificationTtl {
    type Error = ConfigError;

    fn try_from(hours: u16) -> Result<Self, Self::Error> {
        (1..=720)
            .contains(&hours)
            .ok_or(invalid("accounts.verification_ttl_hours", "must be between 1 and 720 hours"))?;
        Ok(Self(hours))
    }
}

impl RecoveryTtl {
    #[must_use]
    pub const fn minutes(self) -> u16 {
        self.0
    }

    /// Lifetime in seconds, as bound to Postgres `bigint` parameters.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0 as i64 * 60
    }
}

/// Thirty minutes: long enough for a mail to arrive, short enough that a link
/// left in an inbox stops working the same day.
impl Default for RecoveryTtl {
    fn default() -> Self {
        Self(30)
    }
}

impl TryFrom<u16> for RecoveryTtl {
    type Error = ConfigError;

    fn try_from(minutes: u16) -> Result<Self, Self::Error> {
        (5..=1440).contains(&minutes).ok_or(invalid(
            "accounts.recovery_ttl_minutes",
            "must be between 5 and 1440 minutes (one day)",
        ))?;
        Ok(Self(minutes))
    }
}

impl UnverifiedGrace {
    /// An unverified identity never authenticates.
    pub const NONE: Self = Self(0);

    #[must_use]
    pub const fn hours(self) -> u16 {
        self.0
    }

    /// The grace in seconds, as bound to Postgres `bigint` parameters.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0 as i64 * 3600
    }
}

impl TryFrom<u16> for UnverifiedGrace {
    type Error = ConfigError;

    fn try_from(hours: u16) -> Result<Self, Self::Error> {
        (hours <= 8760).ok_or(invalid(
            "accounts.unverified_grace_hours",
            "must be between 0 and 8760 hours (one year)",
        ))?;
        Ok(Self(hours))
    }
}

impl AccountConfig {
    #[must_use]
    pub const fn scope(&self) -> SessionScope {
        SessionScope {
            org_id: self.org_id,
            app_id: self.app_id,
            unverified_grace: self.unverified_grace_hours,
        }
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

    /// Whether any namespace is served on the service listener.
    #[must_use]
    pub fn uses_service_listener(&self) -> bool {
        self.0.values().any(|account| account.service_key_env.is_some())
    }

    /// Whether any namespace keeps delegated grants.
    #[must_use]
    pub fn uses_delegation(&self) -> bool {
        self.0.values().any(|account| account.delegation.is_some())
    }

    /// Each delegating namespace's org, app and policy, for retention.
    pub fn delegations(&self) -> impl Iterator<Item = (Uuid, Uuid, &DelegationConfig)> {
        self.0.values().filter_map(|account| {
            account.delegation.as_ref().map(|policy| (account.org_id, account.app_id, policy))
        })
    }

    /// The apps whose feed events send `NOTIFY strongroom_events`.
    pub fn notify_apps(&self) -> impl Iterator<Item = Uuid> {
        self.0.values().filter(|account| account.notify_events).map(|account| account.app_id)
    }

    /// The environment variables holding service keys, one per keyed namespace.
    pub fn service_key_vars(&self) -> impl Iterator<Item = &str> {
        self.0.values().filter_map(|account| account.service_key_env.as_ref().map(EnvName::as_str))
    }

    /// Reads and digests each configured service key from `env`.
    ///
    /// Only the daemon calls this: operator commands never need the keys.
    ///
    /// # Errors
    ///
    /// [`ConfigError::ServiceKey`] naming the namespace and variable when the
    /// variable is unset, not UTF-8, malformed, or holds another namespace's key.
    pub fn service_keys(
        &self,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<ServiceKeys, ConfigError> {
        let mut keys = BTreeMap::new();
        for (name, account) in &self.0 {
            let Some(variable) = &account.service_key_env else {
                continue;
            };
            let refuse = |reason| ConfigError::ServiceKey {
                namespace: name.clone(),
                variable: variable.as_str().to_owned(),
                reason,
            };
            let value = env(variable.as_str()).ok_or_else(|| refuse("is not set"))?;
            // Zeroized on every path, including a value that is not UTF-8.
            let bytes = Zeroizing::new(value.into_encoded_bytes());
            let value = str::from_utf8(&bytes).map_err(|_| refuse("is not valid UTF-8"))?;
            let digest = ServiceKeyDigest::from_key(value).map_err(|_| {
                refuse(
                    "must hold `srk1_` followed by 43 base64url characters encoding 32 random \
                     bytes",
                )
            })?;
            let shared = keys.values().any(|other: &ServiceKeyDigest| other.same_key(&digest));
            (!shared).ok_or_else(|| refuse("holds the same key as another namespace"))?;
            keys.insert(name.clone(), digest);
        }
        Ok(ServiceKeys(keys))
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
                        || other.table == account.table
                        || (other.service_key_env.is_some()
                            && other.service_key_env == account.service_key_env))
            }) {
                return Err(invalid(
                    "accounts",
                    "namespaces must have distinct orgs, apps, adapter tables and service keys",
                ));
            }
            (!account.register || account.service_key_env.is_some())
                .ok_or(invalid("accounts.register", "needs `service_key_env`"))?;
            (account.register_kinds == RegisterKinds::default() || account.register)
                .ok_or(invalid("accounts.register_kinds", "needs `register`"))?;
            (!account.import || account.service_key_env.is_some())
                .ok_or(invalid("accounts.import", "needs `service_key_env`"))?;
            if let Some(delegation) = &account.delegation {
                account
                    .service_key_env
                    .is_some()
                    .ok_or(invalid("accounts.delegation", "needs `service_key_env`"))?;
                delegation.validate()?;
            }
        }
        Ok(())
    }
}

impl ServiceKeys {
    /// The digest for `namespace`, when it has a service key.
    #[must_use]
    pub fn get(&self, namespace: &str) -> Option<&ServiceKeyDigest> {
        self.0.get(namespace)
    }

    /// Builds the set directly, for embedders that hold their keys elsewhere.
    #[must_use]
    pub fn from_digests(keys: impl IntoIterator<Item = (String, ServiceKeyDigest)>) -> Self {
        Self(keys.into_iter().collect())
    }
}

#[cfg(test)]
mod tests;
