//! `[accounts.<name>.delegation]`: delegated grants (OAuth custody) for one
//! namespace. The application serves the protocol; Strongroom keeps its
//! clients, codes, grants and personal access tokens, on the service listener.

use serde::Deserialize;

use super::{ConfigError, invalid};

/// Most spent refresh rows one grant may retain: `floor(refresh window /
/// minimum interval) + 1`.
pub const MAX_RETAINED_REFRESH_ROWS: u64 = 100_000;

/// One namespace's delegation policy. Every key but `resources` has a default.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationConfig {
    /// Canonical `https` resource URIs a grant or personal token may name.
    pub resources: Vec<String>,
    /// Open RFC 7591 registration on the service API. Preregistration by the
    /// operator works either way.
    #[serde(default = "defaults::yes")]
    pub dynamic_registration: bool,
    /// Accept clients identified by the URL of a metadata document they
    /// publish. Off unless asked for: it has Strongroom fetch URLs that
    /// strangers name.
    #[serde(default)]
    pub client_id_metadata_documents: bool,
    /// Lifetime of an access token, 60 to 86400 seconds.
    #[serde(default = "defaults::access_ttl")]
    pub access_ttl_seconds: u32,
    /// The sliding refresh window: each refresh renews it; spent refresh
    /// tokens are kept this long. 1 to 400 days.
    #[serde(default = "defaults::thirty")]
    pub refresh_ttl_days: u16,
    /// Shortest interval between two refreshes of one grant, 1 to 3600 seconds.
    #[serde(default = "defaults::min_refresh_interval")]
    pub min_refresh_interval_seconds: u32,
    /// How long a client may present the refresh token it just spent again,
    /// while the pair issued in its place is still unused (a response lost
    /// on the way back), 0 to the refresh window in seconds. 0, the default,
    /// treats every spent token as reuse and ends the grant. Retries of one
    /// grant are `min_refresh_interval_seconds` apart. The Matrix
    /// Client-Server API requires retries.
    #[serde(default)]
    pub refresh_retry_grace_seconds: u32,
    /// Optional absolute cap from consent, 1 to 3650 days. Unset: none.
    #[serde(default)]
    pub max_lifetime_days: Option<u16>,
    /// Lifetime of a personal access token, renewable: 1 to 365 days.
    #[serde(default = "defaults::thirty")]
    pub personal_token_days: u16,
    /// Active personal tokens per member, 1 to 100.
    #[serde(default = "defaults::max_personal_tokens")]
    pub max_personal_tokens: u16,
    /// Lifetime of an authorization code, 30 to 600 seconds.
    #[serde(default = "defaults::code_ttl")]
    pub code_ttl_seconds: u16,
    /// Dynamic clients no grant references yet, 1 to 100000.
    #[serde(default = "defaults::max_provisional_clients")]
    pub max_provisional_clients: u32,
    /// Hours a provisional client may stay idle before prune, 1 to 8760.
    #[serde(default = "defaults::provisional_idle_hours")]
    pub provisional_idle_hours: u16,
    /// All dynamic clients until pruned, at least `max_provisional_clients`,
    /// at most 100000.
    #[serde(default = "defaults::max_dynamic_clients")]
    pub max_dynamic_clients: u32,
    /// Days an established dynamic client with nothing left may stay idle,
    /// 1 to 3650.
    #[serde(default = "defaults::thirty")]
    pub client_idle_days: u16,
    /// Days revoked or lapsed rows and disconnect receipts are kept, 1 to
    /// 3650. At least a day: receipts must outlive the fixed 60-minute
    /// disconnect retry window.
    #[serde(default = "defaults::thirty")]
    pub revoked_retention_days: u16,
}

mod defaults {
    pub const fn yes() -> bool {
        true
    }

    pub const fn access_ttl() -> u32 {
        3600
    }

    pub const fn thirty() -> u16 {
        30
    }

    pub const fn min_refresh_interval() -> u32 {
        60
    }

    pub const fn max_personal_tokens() -> u16 {
        10
    }

    pub const fn code_ttl() -> u16 {
        300
    }

    pub const fn max_provisional_clients() -> u32 {
        200
    }

    pub const fn provisional_idle_hours() -> u16 {
        24
    }

    pub const fn max_dynamic_clients() -> u32 {
        1000
    }
}

const SECONDS_PER_DAY: u64 = 86_400;

impl DelegationConfig {
    /// The defaults with these resources, which must still be validated.
    #[must_use]
    pub fn with_resources(resources: impl IntoIterator<Item = String>) -> Self {
        Self {
            resources: resources.into_iter().collect(),
            dynamic_registration: true,
            client_id_metadata_documents: false,
            access_ttl_seconds: defaults::access_ttl(),
            refresh_ttl_days: defaults::thirty(),
            min_refresh_interval_seconds: defaults::min_refresh_interval(),
            refresh_retry_grace_seconds: 0,
            max_lifetime_days: None,
            personal_token_days: defaults::thirty(),
            max_personal_tokens: defaults::max_personal_tokens(),
            code_ttl_seconds: defaults::code_ttl(),
            max_provisional_clients: defaults::max_provisional_clients(),
            provisional_idle_hours: defaults::provisional_idle_hours(),
            max_dynamic_clients: defaults::max_dynamic_clients(),
            client_idle_days: defaults::thirty(),
            revoked_retention_days: defaults::thirty(),
        }
    }

    /// Checks every bound, the resources, and the refresh-history ratio.
    ///
    /// # Errors
    ///
    /// [`ConfigError::Invalid`] naming the first offending key.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let field = |name| invalid(name, BOUNDS);
        (1..=16)
            .contains(&self.resources.len())
            .ok_or(invalid("accounts.delegation.resources", "must list 1 to 16 resource URIs"))?;
        for (index, resource) in self.resources.iter().enumerate() {
            strongroom::resource::validate_resource(resource).map_err(|_| {
                invalid(
                    "accounts.delegation.resources",
                    "must be absolute https URIs in canonical form: lower-case scheme and host, \
                     no default port, no userinfo, query or fragment, no trailing slash after \
                     the host",
                )
            })?;
            (!self.resources[..index].contains(resource)).ok_or(invalid(
                "accounts.delegation.resources",
                "must not list a resource twice",
            ))?;
        }
        (60..=86_400)
            .contains(&self.access_ttl_seconds)
            .ok_or(field("accounts.delegation.access_ttl_seconds"))?;
        (1..=400)
            .contains(&self.refresh_ttl_days)
            .ok_or(field("accounts.delegation.refresh_ttl_days"))?;
        (1..=3600)
            .contains(&self.min_refresh_interval_seconds)
            .ok_or(field("accounts.delegation.min_refresh_interval_seconds"))?;
        (i64::from(self.refresh_retry_grace_seconds) <= self.refresh_ttl_secs()).ok_or(invalid(
            "accounts.delegation.refresh_retry_grace_seconds",
            "must not exceed the refresh window (refresh_ttl_days x 86400)",
        ))?;
        self.max_lifetime_days
            .is_none_or(|days| (1..=3650).contains(&days))
            .ok_or(field("accounts.delegation.max_lifetime_days"))?;
        (1..=365)
            .contains(&self.personal_token_days)
            .ok_or(field("accounts.delegation.personal_token_days"))?;
        (1..=100)
            .contains(&self.max_personal_tokens)
            .ok_or(field("accounts.delegation.max_personal_tokens"))?;
        (30..=600)
            .contains(&self.code_ttl_seconds)
            .ok_or(field("accounts.delegation.code_ttl_seconds"))?;
        (1..=100_000)
            .contains(&self.max_provisional_clients)
            .ok_or(field("accounts.delegation.max_provisional_clients"))?;
        (1..=8760)
            .contains(&self.provisional_idle_hours)
            .ok_or(field("accounts.delegation.provisional_idle_hours"))?;
        (self.max_provisional_clients..=100_000).contains(&self.max_dynamic_clients).ok_or(
            invalid(
                "accounts.delegation.max_dynamic_clients",
                "must be at least `max_provisional_clients` and at most 100000",
            ),
        )?;
        (1..=3650)
            .contains(&self.client_idle_days)
            .ok_or(field("accounts.delegation.client_idle_days"))?;
        (1..=3650).contains(&self.revoked_retention_days).ok_or(invalid(
            "accounts.delegation.revoked_retention_days",
            "must be between 1 and 3650 days: disconnect receipts must outlive the 60-minute \
             retry window",
        ))?;
        (self.retained_refresh_rows().is_some_and(|rows| rows <= MAX_RETAINED_REFRESH_ROWS)).ok_or(
            invalid(
                "accounts.delegation.min_refresh_interval_seconds",
                "keeps too much refresh history: floor(refresh_ttl_days x 86400 / \
                 min_refresh_interval_seconds) + 1, doubled when refresh_retry_grace_seconds \
                 is set, must not exceed 100000",
            ),
        )
    }

    /// The most spent refresh rows one grant can retain, with checked
    /// arithmetic in seconds; `None` on overflow or a zero interval.
    ///
    /// Refreshes are one minimum interval apart, and so are retries when
    /// `refresh_retry_grace_seconds` admits them: twice the rows.
    #[must_use]
    pub fn retained_refresh_rows(&self) -> Option<u64> {
        let refreshes = u64::from(self.refresh_ttl_days)
            .checked_mul(SECONDS_PER_DAY)?
            .checked_div(u64::from(self.min_refresh_interval_seconds))?
            .checked_add(1)?;
        if self.refresh_retry_grace_seconds == 0 {
            Some(refreshes)
        } else {
            refreshes.checked_mul(2)
        }
    }

    /// Whether `resource` is listed now. Removing one denies its codes,
    /// refreshes and introspections while it is absent.
    #[must_use]
    pub fn lists(&self, resource: &str) -> bool {
        self.resources.iter().any(|listed| listed == resource)
    }

    #[must_use]
    pub fn access_ttl_secs(&self) -> i64 {
        i64::from(self.access_ttl_seconds)
    }

    #[must_use]
    pub fn refresh_ttl_secs(&self) -> i64 {
        i64::from(self.refresh_ttl_days) * 86_400
    }

    #[must_use]
    pub fn min_refresh_interval_secs(&self) -> i64 {
        i64::from(self.min_refresh_interval_seconds)
    }

    #[must_use]
    pub fn refresh_retry_grace_secs(&self) -> i64 {
        i64::from(self.refresh_retry_grace_seconds)
    }

    /// `None` when no absolute cap is configured: grants then carry
    /// `'infinity'`.
    #[must_use]
    pub fn max_lifetime_secs(&self) -> Option<i64> {
        self.max_lifetime_days.map(|days| i64::from(days) * 86_400)
    }

    #[must_use]
    pub fn personal_token_secs(&self) -> i64 {
        i64::from(self.personal_token_days) * 86_400
    }

    #[must_use]
    pub fn code_ttl_secs(&self) -> i64 {
        i64::from(self.code_ttl_seconds)
    }
}

const BOUNDS: &str = "is out of range: see the annotated strongroom.toml for its bounds";

#[cfg(test)]
mod tests;
