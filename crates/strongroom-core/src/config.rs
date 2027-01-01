//! Deployment configuration: TOML parsed with serde, then validated.

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::Deserialize;
use thiserror::Error;

mod accounts;
mod browser;
mod delegation;
mod limits;
mod network;
mod oidc;
mod webauthn;
pub use webauthn::{Authenticator, PasskeyConfig};
mod passwords;
mod tokens;
pub use accounts::{
    AccountConfig, AccountsConfig, AdapterTable, EnvName, RecoveryTtl, RegisterKinds, ServiceKeys,
    UnverifiedGrace, VerificationTtl,
};
pub use browser::{BrowserConfig, BrowserOrigin};
pub use delegation::{DelegationConfig, MAX_RETAINED_REFRESH_ROWS};
pub use limits::{
    AccountControlLimits, DelegationClientLimits, DelegationLimits, EventFeedLimits, ImportLimits,
    KeyedRate, LoginLimits, PasswordChangeLimits, Rate, RecoveryIssueLimits, RecoveryLimits,
    RegistrationCancelLimits, RegistrationLimits, RotationLimits, VerificationIssueLimits,
    VerifyLimits,
};
pub use network::TrustedProxy;
pub use oidc::{AuthorizationCode, OAuthProfile, OidcAlgorithm, OidcConfig, OidcProvider};
pub use passwords::{PasswordPolicy, PasswordRefusal};
pub use tokens::{AudienceConfig, TokenTtl, TokensConfig};

/// Complete deployment configuration (`strongroom.toml`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub oidc: OidcConfig,
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub sessions: SessionConfig,
    #[serde(default)]
    pub cookies: CookieConfig,
    #[serde(default)]
    pub login_limits: LoginLimits,
    #[serde(default)]
    pub rotation_limits: RotationLimits,
    #[serde(default)]
    pub registration_limits: RegistrationLimits,
    #[serde(default)]
    pub verification_issue_limits: VerificationIssueLimits,
    #[serde(default)]
    pub verify_limits: VerifyLimits,
    #[serde(default)]
    pub recovery_issue_limits: RecoveryIssueLimits,
    #[serde(default)]
    pub recovery_limits: RecoveryLimits,
    #[serde(default)]
    pub password_change_limits: PasswordChangeLimits,
    #[serde(default)]
    pub registration_cancel_limits: RegistrationCancelLimits,
    #[serde(default)]
    pub event_feed_limits: EventFeedLimits,
    #[serde(default)]
    pub account_control_limits: AccountControlLimits,
    #[serde(default)]
    pub import_limits: ImportLimits,
    #[serde(default)]
    pub delegation_client_limits: DelegationClientLimits,
    #[serde(default)]
    pub delegation_limits: DelegationLimits,
    #[serde(default)]
    pub passwords: PasswordPolicy,
    #[serde(default)]
    pub browser: BrowserConfig,
    #[serde(default)]
    pub accounts: AccountsConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    /// Audience tokens; absent means none are minted and no key set is served.
    #[serde(default)]
    pub tokens: Option<TokensConfig>,
    /// Pepper for imported `hmac_sha256$v1` records, from
    /// [`LEGACY_HMAC_PEPPER_ENV`] or [`LEGACY_HMAC_PEPPER_FILE_ENV`] only.
    #[serde(skip)]
    pub legacy_hmac_pepper: Option<LegacyPepper>,
    /// Path to a file containing exactly 32 raw key bytes, without a newline.
    #[serde(default)]
    mfa_key_file: Option<PathBuf>,
    #[serde(skip)]
    mfa_key: Option<crate::auth::totp::TotpKey>,
}

/// A legacy HMAC pepper. `Debug` redacts it; the bytes zeroize on drop.
#[derive(Clone)]
pub struct LegacyPepper(zeroize::Zeroizing<Vec<u8>>);

impl LegacyPepper {
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

crate::redacted::redacted_debug!(LegacyPepper);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Socket address the public API binds. Keep it on loopback or a private
    /// interface behind a TLS-terminating proxy.
    pub listen: SocketAddr,
    /// Unauthenticated liveness/readiness listener. Loopback unless
    /// `admin_allow_remote`; [`ADMIN_LISTEN_ENV`] overrides it.
    #[serde(default = "defaults::admin_listen")]
    pub admin_listen: SocketAddr,
    /// Permit a non-loopback `admin_listen` (e.g. container health probes).
    #[serde(default)]
    pub admin_allow_remote: bool,
    /// Service API listener: registration, verification and recovery links and
    /// the event feed, authenticated by each namespace's service key. Loopback
    /// unless `service_allow_remote`. Never the public listener.
    #[serde(default)]
    pub service_listen: Option<SocketAddr>,
    /// Permit a non-loopback `service_listen` (a private network).
    #[serde(default)]
    pub service_allow_remote: bool,
    /// Peers whose `X-Forwarded-For` names the client. Empty: every client is
    /// its TCP peer, so a proxy in front makes all clients share one budget.
    #[serde(default)]
    pub trusted_proxies: Vec<TrustedProxy>,
    /// Open client connections per listener; further ones are closed on accept.
    #[serde(default = "defaults::max_connections")]
    pub max_connections: NonZeroU16,
    /// Time to receive a request's headers, and the idle keep-alive limit.
    #[serde(default = "defaults::header_timeout")]
    pub header_timeout_seconds: NonZeroU16,
    /// Whole-request deadline; a handler still running then gets a 503.
    #[serde(default = "defaults::request_timeout")]
    pub request_timeout_seconds: NonZeroU16,
    /// Concurrent `/me`, `/auth/rotate` and `/auth/logout` handlers.
    #[serde(default = "defaults::max_session_requests")]
    pub max_session_requests: NonZeroU16,
    /// After SIGTERM/SIGINT, time in-flight requests get before exit.
    #[serde(default = "defaults::shutdown_grace")]
    pub shutdown_grace_seconds: NonZeroU16,
}

const fn n(value: u16) -> NonZeroU16 {
    NonZeroU16::new(value).expect("nonzero default")
}

mod defaults {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
    use std::num::NonZeroU16;

    use super::n;

    pub const fn admin_listen() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8081))
    }

    pub const fn max_connections() -> NonZeroU16 {
        n(1024)
    }

    pub const fn header_timeout() -> NonZeroU16 {
        n(5)
    }

    pub const fn request_timeout() -> NonZeroU16 {
        n(30)
    }

    pub const fn max_session_requests() -> NonZeroU16 {
        n(64)
    }

    pub const fn shutdown_grace() -> NonZeroU16 {
        n(10)
    }

    /// Logins hold row locks while hashing, so the lock bound allows for a few
    /// queued slow legacy hashes, and the statement bound sits above it.
    pub const fn statement_timeout() -> u32 {
        15
    }

    pub const fn lock_timeout() -> u32 {
        10
    }

    pub const fn idle_in_transaction_timeout() -> u32 {
        60
    }

    pub const fn acquire_timeout() -> u32 {
        3
    }

    /// Thirty days: long enough for a remembered browser session to keep
    /// rotating, short enough that a leaked token eventually dies on its own.
    pub fn max_lifetime() -> super::SessionTtl {
        super::SessionTtl::from_secs(30 * 24 * 60 * 60).expect("bounded default")
    }

    pub const fn rotation_interval() -> u32 {
        60
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// libpq-style connection URL. Holds credentials, so `Debug` redacts it.
    /// Prefer [`DATABASE_URL_ENV`] or [`DATABASE_URL_FILE_ENV`] over the file.
    #[serde(default)]
    pub url: String,
    /// Schema holding every Strongroom table; set as the connection `search_path`.
    pub schema: SchemaName,
    pub max_connections: u32,
    /// Longest single statement on a serving connection, lock waits included.
    #[serde(default = "defaults::statement_timeout")]
    pub statement_timeout_seconds: u32,
    /// Longest wait for one row lock; it must leave room inside the statement bound.
    #[serde(default = "defaults::lock_timeout")]
    pub lock_timeout_seconds: u32,
    /// Open transaction with no statement running (a client that went away).
    #[serde(default = "defaults::idle_in_transaction_timeout")]
    pub idle_in_transaction_timeout_seconds: u32,
    /// Wait for a pooled connection; exhaustion fails fast instead of queueing.
    #[serde(default = "defaults::acquire_timeout")]
    pub acquire_timeout_seconds: u32,
    /// Apps whose feed events send `NOTIFY`, from `[accounts.*] notify_events`;
    /// passed to every connection as `strongroom.notify_apps`. Not a TOML key.
    #[serde(skip)]
    pub notify_apps: Box<[uuid::Uuid]>,
}

impl DatabaseConfig {
    /// A programmatically built configuration with the serving timeout defaults.
    #[must_use]
    pub fn new(url: impl Into<String>, schema: SchemaName, max_connections: u32) -> Self {
        Self {
            url: url.into(),
            schema,
            max_connections,
            statement_timeout_seconds: defaults::statement_timeout(),
            lock_timeout_seconds: defaults::lock_timeout(),
            idle_in_transaction_timeout_seconds: defaults::idle_in_transaction_timeout(),
            acquire_timeout_seconds: defaults::acquire_timeout(),
            notify_apps: Box::default(),
        }
    }
}

/// How long terminal sessions, verification and recovery links and audit
/// events are kept, and whether the daemon sweeps them itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    /// Days a revoked or expired session row is kept before deletion.
    pub sessions_days: NonZeroU16,
    /// Days a verification or recovery link is kept after its expiry, whatever
    /// its state.
    pub tokens_days: NonZeroU16,
    /// Days an audit event is kept before deletion.
    pub events_days: NonZeroU16,
    /// Minutes between the daemon's own sweeps, 1 to 1440. Unset, the daemon
    /// never prunes: `strongroom-admin prune` is then the only sweep.
    pub prune_interval_minutes: Option<NonZeroU16>,
    /// Rows of each class one round of a daemon sweep handles, 1 to 10000.
    pub prune_batch: NonZeroU16,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        let n = |value| NonZeroU16::new(value).expect("nonzero default");
        Self {
            sessions_days: n(30),
            tokens_days: n(30),
            events_days: n(90),
            prune_interval_minutes: None,
            prune_batch: n(1000),
        }
    }
}

impl RetentionConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        self.prune_interval_minutes.is_none_or(|minutes| minutes.get() <= 1440).ok_or(invalid(
            "retention.prune_interval_minutes",
            "must be between 1 and 1440 minutes (one day)",
        ))?;
        (self.prune_batch.get() <= 10_000)
            .ok_or(invalid("retention.prune_batch", "must be between 1 and 10000 rows"))
    }

    /// Time between the daemon's sweeps, when it sweeps at all.
    #[must_use]
    pub fn prune_interval(&self) -> Option<std::time::Duration> {
        self.prune_interval_minutes
            .map(|minutes| std::time::Duration::from_mins(u64::from(minutes.get())))
    }
}

/// Session lifetime policy: how long one token lives, how long the family it
/// belongs to may be rotated for, and how often a session may rotate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionConfig {
    #[serde(rename = "ttl_seconds")]
    pub ttl: SessionTtl,
    /// Absolute lifetime of a token family, counted from the login that started
    /// it. Rotation never extends a successor past it, so a stolen token cannot
    /// be rotated forever. Must be at least `ttl_seconds`.
    #[serde(rename = "max_lifetime_seconds", default = "defaults::max_lifetime")]
    pub max_lifetime: SessionTtl,
    /// Shortest interval between two rotations of one session. `0` disables the
    /// throttle, which lets a client grow the table one row per request.
    #[serde(rename = "min_rotation_interval_seconds", default = "defaults::rotation_interval")]
    pub min_rotation_interval: u32,
}

/// Session cookie attributes. Defaults to a `__Host-` cookie, which a sibling
/// subdomain cannot overwrite (no cookie tossing).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CookieConfig {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    pub path: String,
}

impl Default for CookieConfig {
    fn default() -> Self {
        Self {
            name: "__Host-strongroom_session".to_owned(),
            secure: true,
            http_only: true,
            same_site: SameSite::Lax,
            path: "/".to_owned(),
        }
    }
}

/// `SameSite` cookie attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SameSite {
    Lax,
    Strict,
    None,
}

/// A Postgres schema name that is safe to splice into SQL text.
///
/// Only unquoted lowercase identifiers are accepted (`[a-z_][a-z0-9_]*`, at most 63
/// bytes, no reserved `pg_` prefix), which is what lets the migration template
/// interpolate it without quoting.
#[derive(Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct SchemaName(String);

/// Session lifetime in seconds, bounded to `1..=400 days`.
///
/// 400 days is the cap browsers apply to cookie lifetimes (RFC 6265bis), so a longer
/// session could never be honoured by its cookie anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "i64")]
pub struct SessionTtl(i64);

/// Overrides `database.url`, keeping credentials out of the configuration file.
pub const DATABASE_URL_ENV: &str = "STRONGROOM_DATABASE_URL";
/// Path of a private file holding the database URL (container/systemd secrets).
pub const DATABASE_URL_FILE_ENV: &str = "STRONGROOM_DATABASE_URL_FILE";
/// Overrides `server.admin_listen`; still subject to the loopback rule.
pub const ADMIN_LISTEN_ENV: &str = "STRONGROOM_ADMIN_LISTEN";
/// Pepper for imported `hmac_sha256$v1` password records (read once at boot).
pub const LEGACY_HMAC_PEPPER_ENV: &str = "STRONGROOM_LEGACY_HMAC_PEPPER";
/// Path of a private file holding that pepper.
pub const LEGACY_HMAC_PEPPER_FILE_ENV: &str = "STRONGROOM_LEGACY_HMAC_PEPPER_FILE";

/// Configuration and secret files are small; refuse anything larger.
const MAX_FILE_BYTES: u64 = 64 * 1024;

/// Why a configuration could not be loaded.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read `{}`", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// TOML diagnostics quote input lines, so only a value-free message is kept.
    #[error("malformed configuration at line {line}, column {column}: {message}")]
    Parse { line: usize, column: usize, message: String },
    #[error("invalid `{field}`: {reason}")]
    Invalid { field: &'static str, reason: &'static str },
    #[error("refusing `{}`: {reason}", path.display())]
    File { path: PathBuf, reason: &'static str },
    /// Never carries the key itself, only where it was looked for.
    #[error("invalid service key for `{namespace}` in `{variable}`: {reason}")]
    ServiceKey { namespace: String, variable: String, reason: &'static str },
    /// Never carries the key itself, only where it was looked for.
    #[error("invalid token signing key in `{variable}`: {reason}")]
    TokenKey { variable: String, reason: &'static str },
}

/// Loading succeeded, but the deployment should be told about these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigWarning {
    /// The file holds the database URL and its group may read it.
    GroupReadableSecret(PathBuf),
    /// The database URL names a remote host without requiring TLS, so the
    /// connection (credentials, password hashes, session digests) may travel
    /// in plaintext. Postgres' default `sslmode=prefer` downgrades silently.
    PlaintextDatabase(Box<str>),
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GroupReadableSecret(path) => {
                write!(f, "`{}` holds the database URL and is group-readable", path.display())
            }
            Self::PlaintextDatabase(host) => write!(
                f,
                "the database URL for `{host}` does not require TLS: add \
                 `sslmode=verify-full` (and `sslrootcert=` for RDS)",
            ),
        }
    }
}

/// A validated configuration plus the non-fatal findings made while loading it.
#[derive(Debug)]
pub struct Loaded {
    pub config: Config,
    pub warnings: Vec<ConfigWarning>,
}

impl Config {
    /// [`Config::load`] without environment overrides, discarding warnings.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the file is unreadable, unsafe, malformed or invalid.
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::load(path, |_| None).map(|loaded| loaded.config)
    }

    /// Reads the TOML file at `path`, applies `env` overrides, then validates.
    ///
    /// `env` is consulted for [`DATABASE_URL_ENV`] and [`DATABASE_URL_FILE_ENV`].
    /// Files holding the database URL must not be world-readable; no file may be
    /// group- or world-writable.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a file is unreadable, unsafe, malformed or invalid.
    pub fn load(
        path: impl AsRef<Path>,
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Loaded, ConfigError> {
        let path = path.as_ref();
        let mut warnings = Vec::new();
        let (input, mode) = read_bounded(path)?;
        let mut config = Self::parse_toml(&input)?;
        config.load_mfa_key(&mut warnings)?;
        check_mode(path, mode, !config.database.url.is_empty(), &mut warnings)?;
        let url = env(DATABASE_URL_ENV);
        if let Some(file) = env(DATABASE_URL_FILE_ENV) {
            url.is_none()
                .ok_or(invalid(DATABASE_URL_FILE_ENV, "conflicts with STRONGROOM_DATABASE_URL"))?;
            let file = PathBuf::from(file);
            let (mut secret, mode) = read_bounded(&file)?;
            check_mode(&file, mode, true, &mut warnings)?;
            secret.truncate(secret.trim_end_matches(['\r', '\n']).len());
            config.database.url = secret;
        }
        if let Some(url) = url {
            config.database.url =
                url.into_string().map_err(|_| invalid(DATABASE_URL_ENV, "must be valid UTF-8"))?;
        }
        let pepper = env(LEGACY_HMAC_PEPPER_ENV);
        if let Some(file) = env(LEGACY_HMAC_PEPPER_FILE_ENV) {
            pepper.is_none().ok_or(invalid(
                LEGACY_HMAC_PEPPER_FILE_ENV,
                "conflicts with STRONGROOM_LEGACY_HMAC_PEPPER",
            ))?;
            let file = PathBuf::from(file);
            let (mut secret, mode) = read_bounded(&file)?;
            check_mode(&file, mode, true, &mut warnings)?;
            secret.truncate(secret.trim_end_matches(['\r', '\n']).len());
            config.legacy_hmac_pepper = Some(LegacyPepper(secret.into_bytes().into()));
        }
        if let Some(pepper) = pepper {
            let pepper = pepper
                .into_string()
                .map_err(|_| invalid(LEGACY_HMAC_PEPPER_ENV, "must be valid UTF-8"))?;
            config.legacy_hmac_pepper = Some(LegacyPepper(pepper.into_bytes().into()));
        }
        if let Some(pepper) = &config.legacy_hmac_pepper {
            (pepper.bytes().len() >= crate::auth::password::LEGACY_HMAC_MIN_PEPPER_BYTES)
                .ok_or(invalid(LEGACY_HMAC_PEPPER_ENV, "must be at least 32 bytes"))?;
        }
        if let Some(listen) = env(ADMIN_LISTEN_ENV) {
            config.server.admin_listen =
                listen.to_str().and_then(|listen| listen.parse().ok()).ok_or(invalid(
                    ADMIN_LISTEN_ENV,
                    "must be a socket address such as 127.0.0.1:8081",
                ))?;
        }
        config.validate()?;
        warnings.extend(config.database.transport_warning());
        Ok(Loaded { config, warnings })
    }

    fn parse_toml(input: &str) -> Result<Self, ConfigError> {
        let mut config: Self = toml::from_str(input).map_err(|error| parse_error(input, &error))?;
        config.database.notify_apps = config.accounts.notify_apps().collect();
        Ok(config)
    }

    fn load_mfa_key(&mut self, warnings: &mut Vec<ConfigWarning>) -> Result<(), ConfigError> {
        if let Some(path) = &self.mfa_key_file {
            let read_error = |source| ConfigError::Read { path: path.clone(), source };
            let metadata = fs::metadata(path).map_err(read_error)?;
            if !metadata.is_file() || metadata.len() != 32 {
                return Err(invalid("mfa_key_file", "must be a regular file of 32 raw bytes"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                check_mode(path, metadata.permissions().mode(), true, warnings)?;
            }
            let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(33));
            File::open(path)
                .map_err(read_error)?
                .take(33)
                .read_to_end(&mut bytes)
                .map_err(read_error)?;
            self.mfa_key = Some(
                crate::auth::totp::TotpKey::new(&bytes)
                    .map_err(|_| invalid("mfa_key_file", "must contain exactly 32 raw bytes"))?,
            );
        }
        Ok(())
    }

    /// The validated at-rest encryption key, if MFA is configured.
    #[must_use]
    pub const fn mfa_key(&self) -> Option<&crate::auth::totp::TotpKey> {
        self.mfa_key.as_ref()
    }

    /// Checks the cross-field rules serde cannot express.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] naming the first offending field.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.oidc.validate()?;
        for (_, account) in self.accounts.iter() {
            for name in &account.oidc_providers {
                self.oidc
                    .providers
                    .iter()
                    .any(|provider| provider.name == *name)
                    .ok_or(invalid("accounts.oidc_providers", "references an unknown provider"))?;
            }
        }
        (self.mfa_key_file.is_some() == self.mfa_key.is_some())
            .ok_or(invalid("mfa_key_file", "must be loaded through Config::load or FromStr"))?;
        self.server.validate()?;
        self.login_limits.validate_slots()?;
        self.login_limits.validate()?;
        self.registration_limits.validate()?;
        self.verification_issue_limits.validate()?;
        self.verify_limits.validate()?;
        self.rotation_limits.validate()?;
        self.recovery_issue_limits.validate()?;
        self.recovery_limits.validate()?;
        self.password_change_limits.validate()?;
        self.passwords.validate()?;
        self.retention.validate()?;
        self.database.validate()?;
        self.sessions.validate()?;
        self.cookies.validate()?;
        (self.cookies.secure || self.server.listen.ip().is_loopback())
            .ok_or(invalid("cookies.secure", "`false` is only allowed on a loopback listener"))?;
        self.browser.validate()?;
        self.accounts.validate()?;
        for (_, account) in self.accounts.iter() {
            if let Some(passkeys) = &account.webauthn {
                passkeys.build()?;
                passkeys.attestation()?;
            }
        }
        if let Some(tokens) = &self.tokens {
            tokens.validate(&self.accounts)?;
        }
        (!self.accounts.uses_service_listener() || self.server.service_listen.is_some()).ok_or(
            invalid("server.service_listen", "must be set when a namespace has `service_key_env`"),
        )?;
        // Strongroom has no TLS: grant secrets cross the service listener, so
        // a remote deployment puts a TLS proxy in front of a loopback one.
        (!self.accounts.uses_delegation()
            || self.server.service_listen.is_some_and(|service| service.ip().is_loopback()))
        .ok_or(invalid(
            "server.service_listen",
            "must be a loopback address when a namespace has `[accounts.<name>.delegation]`, \
             whatever `service_allow_remote` says",
        ))
    }
}

impl FromStr for Config {
    type Err = ConfigError;

    /// Parses and validates a TOML document, without environment overrides.
    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let mut config = Self::parse_toml(input)?;
        config.load_mfa_key(&mut Vec::new())?;
        config.validate()?;
        Ok(config)
    }
}

impl ServerConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        (self.trusted_proxies.len() <= 64)
            .ok_or(invalid("server.trusted_proxies", "must contain at most 64 blocks"))?;
        (self.admin_listen.ip().is_loopback() || self.admin_allow_remote).ok_or(invalid(
            "server.admin_listen",
            "is unauthenticated: use a loopback address or set `admin_allow_remote = true`",
        ))?;
        (self.admin_listen != self.listen)
            .ok_or(invalid("server.admin_listen", "must differ from `server.listen`"))?;
        let Some(service) = self.service_listen else {
            return Ok(());
        };
        (service.ip().is_loopback() || self.service_allow_remote).ok_or(invalid(
            "server.service_listen",
            "use a loopback address or set `service_allow_remote = true` for a private network",
        ))?;
        (service != self.listen && service != self.admin_listen).ok_or(invalid(
            "server.service_listen",
            "must differ from `server.listen` and `server.admin_listen`",
        ))
    }
}

impl SessionConfig {
    /// A family that may not even outlive one of its tokens is a contradiction,
    /// and a rotation interval must stay inside the accepted lifetime range.
    fn validate(&self) -> Result<(), ConfigError> {
        (self.max_lifetime >= self.ttl)
            .ok_or(invalid("sessions.max_lifetime_seconds", "must be at least `ttl_seconds`"))?;
        (i64::from(self.min_rotation_interval) <= SessionTtl::MAX.as_secs()).ok_or(invalid(
            "sessions.min_rotation_interval_seconds",
            "must not exceed 400 days (`0` disables the throttle)",
        ))
    }
}

impl DatabaseConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        (!self.url.trim().is_empty()).ok_or(invalid(
            "database.url",
            "must be set here, in STRONGROOM_DATABASE_URL or in STRONGROOM_DATABASE_URL_FILE",
        ))?;
        (self.max_connections > 0)
            .ok_or(invalid("database.max_connections", "must be at least 1"))?;
        // Zero is Postgres' "no limit": a serving connection must stay bounded.
        for (field, seconds) in [
            ("database.statement_timeout_seconds", self.statement_timeout_seconds),
            ("database.lock_timeout_seconds", self.lock_timeout_seconds),
            (
                "database.idle_in_transaction_timeout_seconds",
                self.idle_in_transaction_timeout_seconds,
            ),
            ("database.acquire_timeout_seconds", self.acquire_timeout_seconds),
        ] {
            (seconds > 0).ok_or(invalid(field, "must be at least 1 second"))?;
        }
        Ok(())
    }
}

impl DatabaseConfig {
    /// Flags a remote connection whose URL does not require TLS.
    ///
    /// Only an explicit `sslmode` of `require` or stronger counts: libpq's
    /// default (`prefer`) falls back to plaintext without telling anyone.
    fn transport_warning(&self) -> Option<ConfigWarning> {
        let parsed = url::Url::parse(self.url.trim()).ok()?;
        let host = parsed.host()?;
        // A loopback or Unix-socket connection does not cross a network. The URL
        // parser does not resolve addresses for non-special schemes, so a
        // literal address arrives as a domain.
        let local = match host {
            url::Host::Ipv4(address) => address.is_loopback(),
            url::Host::Ipv6(address) => address.is_loopback(),
            url::Host::Domain(name) => {
                name.is_empty()
                    || name == "localhost"
                    || name.starts_with('/')
                    || name
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|address| address.is_loopback())
            }
        };
        if local {
            return None;
        }
        // libpq takes the last occurrence of a repeated parameter.
        let mode = parsed
            .query_pairs()
            .filter(|(key, _)| key == "sslmode")
            .map(|(_, value)| value.to_ascii_lowercase())
            .last();
        let required =
            mode.is_some_and(|mode| matches!(&*mode, "require" | "verify-ca" | "verify-full"));
        (!required).then(|| ConfigWarning::PlaintextDatabase(host.to_string().into_boxed_str()))
    }
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &"<redacted>")
            .field("schema", &self.schema)
            .field("max_connections", &self.max_connections)
            .field("statement_timeout_seconds", &self.statement_timeout_seconds)
            .field("lock_timeout_seconds", &self.lock_timeout_seconds)
            .field("idle_in_transaction_timeout_seconds", &self.idle_in_transaction_timeout_seconds)
            .field("acquire_timeout_seconds", &self.acquire_timeout_seconds)
            .field("notify_apps", &self.notify_apps)
            .finish()
    }
}

impl CookieConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        (!self.name.is_empty() && self.name.bytes().all(is_token_byte))
            .ok_or(invalid("cookies.name", "must be a non-empty RFC 6265 token"))?;
        (self.path.starts_with('/') && self.path.bytes().all(is_path_byte))
            .ok_or(invalid("cookies.path", "must start with `/` and contain no `;` or controls"))?;
        (self.secure || self.same_site != SameSite::None)
            .ok_or(invalid("cookies.same_site", "`none` requires `secure = true`"))?;
        // Browsers match these prefixes case-insensitively; no `Domain` is ever emitted.
        let prefix = |prefix: &str| {
            self.name.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        };
        if prefix("__Host-") {
            (self.secure && self.path == "/").ok_or(invalid(
                "cookies.name",
                "`__Host-` requires `secure = true` and `path = \"/\"`",
            ))?;
        }
        (self.secure || !prefix("__Secure-"))
            .ok_or(invalid("cookies.name", "`__Secure-` requires `secure = true`"))
    }
}

impl SameSite {
    /// Attribute value as written in `Set-Cookie`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
            Self::None => "None",
        }
    }
}

impl SchemaName {
    /// Postgres `NAMEDATALEN - 1`.
    const MAX_LEN: usize = 63;

    /// Validates `name` as a schema identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] unless `name` is a plain lowercase identifier.
    pub fn new(name: impl Into<String>) -> Result<Self, ConfigError> {
        let name = name.into();
        let bytes = name.as_bytes();
        let well_formed = bytes.first().is_some_and(|b| b.is_ascii_lowercase() || *b == b'_')
            && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
        (well_formed && bytes.len() <= Self::MAX_LEN)
            .ok_or(invalid("database.schema", "must match [a-z_][a-z0-9_]* (max 63 bytes)"))?;
        (!name.starts_with("pg_"))
            .ok_or(invalid("database.schema", "the `pg_` prefix is reserved by Postgres"))?;
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SchemaName {
    type Error = ConfigError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

impl AsRef<str> for SchemaName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SchemaName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for SchemaName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl SessionTtl {
    /// Longest accepted lifetime: 400 days.
    pub const MAX: Self = Self(400 * 24 * 60 * 60);

    /// Validates a lifetime given in seconds.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] unless `1 <= seconds <= 400 days`.
    pub fn from_secs(seconds: i64) -> Result<Self, ConfigError> {
        (1..=Self::MAX.0)
            .contains(&seconds)
            .ok_or(invalid("sessions.ttl_seconds", "must be between 1 second and 400 days"))?;
        Ok(Self(seconds))
    }

    /// Lifetime in seconds, as bound to Postgres `bigint` parameters.
    #[must_use]
    pub const fn as_secs(self) -> i64 {
        self.0
    }

    #[must_use]
    pub const fn duration(self) -> jiff::SignedDuration {
        jiff::SignedDuration::from_secs(self.0)
    }
}

impl TryFrom<i64> for SessionTtl {
    type Error = ConfigError;

    fn try_from(seconds: i64) -> Result<Self, Self::Error> {
        Self::from_secs(seconds)
    }
}

const fn invalid(field: &'static str, reason: &'static str) -> ConfigError {
    ConfigError::Invalid { field, reason }
}

/// Reads at most [`MAX_FILE_BYTES`] of a regular file, with its Unix mode bits.
fn read_bounded(path: &Path) -> Result<(String, u32), ConfigError> {
    let read_error = |source| ConfigError::Read { path: path.to_owned(), source };
    let refuse = |reason| ConfigError::File { path: path.to_owned(), reason };
    let file = File::open(path).map_err(read_error)?;
    let metadata = file.metadata().map_err(read_error)?;
    metadata.is_file().ok_or_else(|| refuse("not a regular file"))?;
    let mut input = String::new();
    file.take(MAX_FILE_BYTES + 1).read_to_string(&mut input).map_err(read_error)?;
    u64::try_from(input.len())
        .is_ok_and(|len| len <= MAX_FILE_BYTES)
        .ok_or_else(|| refuse("larger than 64 KiB"))?;
    Ok((input, file_mode(&metadata)))
}

#[cfg(unix)]
fn file_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode()
}

#[cfg(not(unix))]
const fn file_mode(_: &fs::Metadata) -> u32 {
    0o600
}

/// Writable files let others change trust settings; readable ones leak credentials.
fn check_mode(
    path: &Path,
    mode: u32,
    secret: bool,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigError> {
    let refuse = |reason| ConfigError::File { path: path.to_owned(), reason };
    (mode & 0o022 == 0).ok_or_else(|| refuse("group- or world-writable"))?;
    if secret {
        (mode & 0o004 == 0)
            .ok_or_else(|| refuse("holds the database URL and is world-readable"))?;
        if mode & 0o040 != 0 {
            warnings.push(ConfigWarning::GroupReadableSecret(path.to_owned()));
        }
    }
    Ok(())
}

/// Position plus a message with quoted values removed: `invalid type: string
/// "postgres://user:pass@..."` must never reach a log.
fn parse_error(input: &str, error: &toml::de::Error) -> ConfigError {
    let offset = error.span().map_or(0, |span| span.start.min(input.len()));
    let before = input.get(..offset).unwrap_or_default();
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |tail| tail.chars().count()) + 1;
    ConfigError::Parse { line, column, message: redact(error.message().trim()) }
}

/// Replaces `"strings"` and non-identifier `` `tokens` `` with `…`.
fn redact(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                let mut escaped = false;
                for c in chars.by_ref() {
                    if !escaped && c == '"' {
                        break;
                    }
                    escaped = !escaped && c == '\\';
                }
                out.push_str("\"…\"");
            }
            '`' => {
                let token: String = chars.by_ref().take_while(|c| *c != '`').collect();
                let plain = token
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
                out.push('`');
                out.push_str(if plain { &token } else { "…" });
                out.push('`');
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// RFC 6265 `cookie-name`: an RFC 2616 token (visible ASCII minus separators).
const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'(' | b')'
                | b'<'
                | b'>'
                | b'@'
                | b','
                | b';'
                | b':'
                | b'\\'
                | b'"'
                | b'/'
                | b'['
                | b']'
                | b'?'
                | b'='
                | b'{'
                | b'}'
        )
}

/// RFC 6265 `path-value`: any ASCII character except controls and `;`.
const fn is_path_byte(b: u8) -> bool {
    (b.is_ascii_graphic() || b == b' ') && b != b';'
}

#[cfg(test)]
mod tests;
