//! Entry points for the `strongroomd` (public) and `strongroom-admin` binaries.
//!
//! Each binary's `main` parses its [`cli`] and calls into here; this is the
//! application boundary, so failures are `anyhow` errors with context.

use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context as _, bail};
use sqlx::PgPool;
use strongroom_core::auth::audience_token::TokenKeys;
use strongroom_core::config::{
    ADMIN_LISTEN_ENV, Config, LEGACY_HMAC_PEPPER_ENV, LEGACY_HMAC_PEPPER_FILE_ENV, SchemaName,
    ServiceKeys, TokensConfig,
};
use strongroom_core::db::migrations::{self, LATEST_VERSION, MigrationOutcome};
use strongroom_core::db::pool::{self, Timeouts};
use strongroom_core::db::prune;
use strongroom_http::admin::AdminState;
use strongroom_http::public::PublicState;
use strongroom_http::service::ServiceState;
use strongroom_http::{Limits, Scope, ServeError};
use tokio::task::JoinSet;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

pub mod cli;
mod delegation_client;
mod document;
mod factors;
mod provision;
mod replace_password;
mod sweeper;

/// Pool shutdown after the drain; connections still out by then are abandoned.
const POOL_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// What the daemon reads before its runtime starts.
pub struct Boot {
    cli: cli::Public,
    config: Config,
    service_keys: ServiceKeys,
    token_keys: Option<TokenKeys>,
}

/// Sets up logging, loads the config and takes the keys out of the environment.
///
/// Only service key digests and parsed signing keys stay in memory, and no
/// thread or child process can read the variables afterwards.
///
/// Call it from `main` before starting any runtime or thread: it changes the
/// process environment.
///
/// # Errors
///
/// Fails when tracing, the config, a service key or a signing key cannot be
/// set up. The variables are removed even then.
pub fn boot_public(cli: cli::Public) -> anyhow::Result<Boot> {
    init_tracing()?;
    let config = load_config(&cli.config, |key| env::var_os(key))?;
    // A missing key must stop the boot before anything connects.
    let service_keys = config.accounts.service_keys(|key| env::var_os(key));
    let token_keys = config.tokens.as_ref().map(|tokens| tokens.keys(|key| env::var_os(key)));
    for variable in config.accounts.service_key_vars() {
        forget_variable(variable);
    }
    for variable in config.tokens.iter().flat_map(TokensConfig::key_vars) {
        forget_variable(variable);
    }
    forget_variable(strongroom_core::config::LEGACY_HMAC_PEPPER_ENV);
    let service_keys = service_keys.context("reading service keys")?;
    let token_keys = token_keys.transpose().context("reading token signing keys")?;
    Ok(Boot { cli, config, service_keys, token_keys })
}

/// Removes `variable` from the process environment.
#[allow(unsafe_code)]
fn forget_variable(variable: &str) {
    // SAFETY: only `boot_public` calls this, and `main` calls `boot_public`
    // before it builds the Tokio runtime: the process has a single thread, so
    // nothing reads or writes the environment concurrently.
    unsafe { env::remove_var(variable) };
}

/// Checks the schema, then serves the public API, health endpoints and, when
/// configured, the service API until SIGTERM/SIGINT.
///
/// # Errors
///
/// Fails when the database, the schema check or a listener cannot be set up,
/// or when a listener stops with an error.
pub async fn run_public(boot: Boot) -> anyhow::Result<()> {
    let Boot { cli, config, service_keys, token_keys } = boot;
    if config.server.listen.ip().is_loopback() && config.server.trusted_proxies.is_empty() {
        tracing::warn!(
            "loopback listener without server.trusted_proxies: clients behind a local proxy \
             share one login budget"
        );
    }
    if cli.migrate {
        tracing::warn!("--migrate: the serving process is applying schema migrations");
        migrate(&config).await?;
    }

    if let Some(pepper) = &config.legacy_hmac_pepper {
        strongroom_core::auth::password::install_legacy_hmac_pepper(pepper.bytes().to_vec())
            .map_err(|_| anyhow::anyhow!("the legacy HMAC pepper is already installed"))?;
        tracing::info!("legacy hmac_sha256$v1 records verify and upgrade to Argon2id on login");
    }

    let pool = pool::connect(&config.database).await.context("connecting to the database")?;
    if let Err(error) = require_schema(&pool, &config.database.schema).await {
        pool.close().await;
        return Err(error);
    }

    let state = PublicState::new(pool.clone(), &config)
        .context("rendering the session cookie and verification redirects")?;
    let state = match token_keys {
        Some(keys) => {
            tracing::info!("minting audience tokens and serving /.well-known/jwks.json");
            state.with_token_keys(&config, keys)
        }
        None => state,
    };
    let health = AdminState::new(pool.clone(), config.database.schema.clone(), state.metrics());
    let service = config
        .server
        .service_listen
        .map(|addr| {
            ServiceState::new(state.db(), &config, &service_keys, state.metrics())
                .map(|s| (addr, s))
        })
        .transpose()?;
    let listener = strongroom_http::bind(config.server.listen).await?;
    let admin = strongroom_http::bind(config.server.admin_listen).await?;
    let service = match service {
        Some((addr, state)) => Some((strongroom_http::bind(addr).await?, state)),
        None => None,
    };
    let scope = Scope::new().with_signal(termination().context("installing signal handlers")?);
    tracing::info!(
        listen = %config.server.listen,
        admin = %config.server.admin_listen,
        service = %config.server.service_listen.map_or_else(|| "-".to_owned(), |addr| addr.to_string()),
        "serving the public API, health endpoints and service API",
    );
    let limits = Limits::public(&config.server);
    let mut servers = JoinSet::new();
    servers.spawn(strongroom_http::public::serve(listener, state, limits, scope.clone_weak()));
    servers.spawn(strongroom_http::admin::serve(admin, health, scope.clone_weak()));
    if let Some((listener, state)) = service {
        servers.spawn(strongroom_http::service::serve(listener, state, limits, scope.clone_weak()));
    }
    if let Some(every) = config.retention.prune_interval() {
        tracing::info!(?every, "sweeping retired sessions, links and events");
        servers.spawn(sweeper::run(
            pool.clone(),
            config.database.schema.clone(),
            config.retention,
            prune::DelegationRetention::from_accounts(&config.accounts),
            every,
            scope.clone_weak(),
        ));
    }
    let grace = Duration::from_secs(config.server.shutdown_grace_seconds.get().into());
    let served = drain(scope, servers, grace).await;
    if tokio::time::timeout(POOL_CLOSE_TIMEOUT, pool.close()).await.is_err() {
        tracing::warn!("database connections still busy at exit");
    }
    served
}

/// The public daemon never creates or upgrades schema objects implicitly.
async fn require_schema(pool: &PgPool, schema: &SchemaName) -> anyhow::Result<()> {
    match pool::schema_version(pool, schema).await.context("reading the schema version")? {
        Some(LATEST_VERSION) => {
            tracing::info!(%schema, version = LATEST_VERSION, "schema ready");
            Ok(())
        }
        Some(found) if found > LATEST_VERSION => bail!(
            "schema `{schema}` is at version {found}, newer than this build's {LATEST_VERSION}: \
             deploy the matching binary"
        ),
        found => bail!(
            "schema `{schema}` is at version {}, this build serves {LATEST_VERSION}: \
             run `strongroom-admin migrate` first",
            found.map_or_else(|| "none".to_owned(), |version| version.to_string()),
        ),
    }
}

/// Applies pending migrations with maintenance timeouts on a dedicated pool.
async fn migrate(config: &Config) -> anyhow::Result<MigrationOutcome> {
    let pool = pool::connect_with(&config.database, Timeouts::MAINTENANCE)
        .await
        .context("connecting to the database for migrations")?;
    let outcome = migrations::run(&pool, &config.database.schema).await;
    pool.close().await;
    let outcome = outcome.context("migrating the schema")?;
    tracing::info!(schema = %config.database.schema, ?outcome, "schema migrated");
    Ok(outcome)
}

/// Sweeps one bounded batch of retired sessions and old events.
async fn prune(config: &Config, limit: u32) -> anyhow::Result<()> {
    (limit > 0).then_some(()).context("--limit must be at least 1")?;
    let pool = pool::connect_with(&config.database, Timeouts::MAINTENANCE)
        .await
        .context("connecting to the database for pruning")?;
    let delegation = prune::DelegationRetention::from_accounts(&config.accounts);
    let swept = prune::prune(&pool, config.retention, &delegation, limit).await;
    pool.close().await;
    let swept = swept.context("pruning sessions and events")?;
    println!(
        "expired {} sessions, deleted {} sessions, {} verification and recovery links, {} \
         events, {} idle MFA lockouts and {} devices (limit {limit} per class)",
        swept.expired, swept.sessions, swept.tokens, swept.events, swept.mfa_locks, swept.devices
    );
    println!(
        "delegation: revoked {} grants and invalidated {} codes of retired clients; deleted {} \
         codes, {} disconnect receipts, {} grants, {} personal tokens, {} spent refresh tokens \
         and {} clients; {} left for a later run",
        swept.retired_grants,
        swept.retired_codes,
        swept.codes,
        swept.disconnects,
        swept.grants,
        swept.personal_tokens,
        swept.refresh_tokens,
        swept.clients,
        swept.deferred,
    );
    Ok(())
}

/// Waits for SIGTERM/SIGINT and then up to `grace` for open requests. A listener
/// that stops before the signal is a failure.
async fn drain(
    scope: Scope,
    mut servers: JoinSet<Result<(), ServeError>>,
    grace: Duration,
) -> anyhow::Result<()> {
    // The grace bounds this wait only. The scope gets no hard phase: requests
    // still open when it is over run on until the process exits.
    let drained = async move {
        scope.cancelled().await;
        tokio::time::timeout(grace, scope.join()).await
    };
    tokio::pin!(drained);
    loop {
        tokio::select! {
            outcome = &mut drained => {
                if let Ok(Ok(joined)) = outcome {
                    tracing::info!(elapsed = ?joined.elapsed(), "drained; shutting down");
                } else {
                    tracing::warn!(?grace, "grace period over with requests still open");
                }
                return Ok(());
            }
            Some(stopped) = servers.join_next() => {
                // Only the signal stops a listener cleanly; the drain continues.
                stopped.context("listener task")??;
            }
        }
    }
}

/// Resolves on the first SIGTERM or SIGINT. Registration happens up front, so a
/// failure stops startup instead of leaving a daemon that cannot be stopped cleanly.
#[cfg(unix)]
fn termination() -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => tracing::info!("SIGTERM received; draining"),
            _ = interrupt.recv() => tracing::info!("SIGINT received; draining"),
        }
    })
}

#[cfg(not(unix))]
fn termination() -> std::io::Result<impl Future<Output = ()> + Send + 'static> {
    Ok(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "cannot wait for Ctrl-C; shutting down");
        }
    })
}

/// Runs one operator command with the configured database authority. Never opens
/// a listener or verifies legacy HMAC passwords, so daemon-only listener and
/// pepper environment settings are ignored.
///
/// # Errors
///
/// Fails on config, database, migration, provisioning, password replacement or
/// factor administration errors, or tracing setup.
pub async fn run_admin(cli: cli::Admin) -> anyhow::Result<()> {
    init_tracing()?;
    let config = load_config(&cli.config, |key| match key {
        ADMIN_LISTEN_ENV | LEGACY_HMAC_PEPPER_ENV | LEGACY_HMAC_PEPPER_FILE_ENV => None,
        _ => env::var_os(key),
    })?;
    match cli.command {
        cli::AdminCommand::Migrate(_) => {
            let outcome = migrate(&config).await?;
            println!("{}", describe(outcome));
            Ok(())
        }
        cli::AdminCommand::Provision(command) => {
            provision::run(&command.document, command.apply, &config).await
        }
        cli::AdminCommand::ReplacePassword(command) => {
            replace_password::run(&command.document, command.apply, &config).await
        }
        cli::AdminCommand::Prune(command) => prune(&config, command.limit).await,
        cli::AdminCommand::DelegationClient(command) => {
            delegation_client::run(command.command, &config).await
        }
        cli::AdminCommand::Factors(command) => factors::run(command.command, &config).await,
    }
}

fn describe(outcome: MigrationOutcome) -> String {
    match outcome {
        MigrationOutcome::Applied => format!("applied: schema created at version {LATEST_VERSION}"),
        MigrationOutcome::Upgraded { from, to } => format!("upgraded: version {from} -> {to}"),
        MigrationOutcome::AlreadyPresent => {
            format!("unchanged: already at version {LATEST_VERSION}")
        }
    }
}

/// Logs to stderr, filtered by `RUST_LOG` (default `info`).
///
/// A log line that cannot be written is dropped. tracing-subscriber would
/// otherwise report it with `eprintln!`, which panics when stderr is gone (a
/// supervisor that closed its pipe): the panic lands in whichever task was
/// logging, such as the SIGTERM handler, and the daemon never shuts down.
fn init_tracing() -> anyhow::Result<()> {
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env()
        .context("parsing RUST_LOG")?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .log_internal_errors(false)
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(|err| anyhow::anyhow!(err))
        .context("installing the tracing subscriber")
}

/// Loads `path` with the environment overrides `env` exposes, logging warnings.
fn load_config(path: &Path, env: impl Fn(&str) -> Option<OsString>) -> anyhow::Result<Config> {
    let loaded = Config::load(path, env).with_context(|| format!("loading {}", path.display()))?;
    for warning in &loaded.warnings {
        tracing::warn!(%warning, "configuration");
    }
    Ok(loaded.config)
}
