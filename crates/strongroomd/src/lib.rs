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
use strongroom_core::config::{ADMIN_LISTEN_ENV, Config, SchemaName};
use strongroom_core::db::migrations::{self, LATEST_VERSION, MigrationOutcome};
use strongroom_core::db::pool::{self, Timeouts};
use strongroom_core::db::prune;
use strongroom_http::admin::AdminState;
use strongroom_http::public::PublicState;
use strongroom_http::{Limits, ServeError, Shutdown};
use tokio::task::JoinSet;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;

pub mod cli;
mod document;
mod provision;
mod replace_password;

/// Pool shutdown after the drain; connections still out by then are abandoned.
const POOL_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Checks the schema, then serves the public API and health endpoints until
/// SIGTERM/SIGINT.
///
/// # Errors
///
/// Fails when tracing, the config, the database, the schema check or a listener
/// cannot be set up, or when a listener stops with an error.
pub async fn run_public(cli: cli::Public) -> anyhow::Result<()> {
    init_tracing()?;

    let config = load_config(&cli.config, |key| env::var_os(key))?;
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

    let pool = pool::connect(&config.database).await.context("connecting to the database")?;
    if let Err(error) = require_schema(&pool, &config.database.schema).await {
        pool.close().await;
        return Err(error);
    }

    let state = PublicState::new(pool.clone(), &config).context("rendering the session cookie")?;
    let health = AdminState::new(pool.clone(), config.database.schema.clone(), state.metrics());
    let listener = strongroom_http::bind(config.server.listen).await?;
    let admin = strongroom_http::bind(config.server.admin_listen).await?;
    let shutdown = Shutdown::new(termination().context("installing signal handlers")?);
    tracing::info!(
        listen = %config.server.listen,
        admin = %config.server.admin_listen,
        "serving the public API and health endpoints",
    );
    let limits = Limits::public(&config.server);
    let mut servers = JoinSet::new();
    servers.spawn(strongroom_http::public::serve(listener, state, limits, shutdown.guard()));
    servers.spawn(strongroom_http::admin::serve(admin, health, shutdown.guard()));
    let grace = Duration::from_secs(config.server.shutdown_grace_seconds.get().into());
    let served = drain(shutdown, servers, grace).await;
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
    let swept = prune::prune(&pool, config.retention, limit).await;
    pool.close().await;
    let swept = swept.context("pruning sessions and events")?;
    println!(
        "expired {} sessions, deleted {} sessions and {} events (limit {limit} per class)",
        swept.expired, swept.sessions, swept.events
    );
    Ok(())
}

/// Waits for SIGTERM/SIGINT and then up to `grace` for open requests. A listener
/// that stops before the signal is a failure.
async fn drain(
    shutdown: Shutdown,
    mut servers: JoinSet<Result<(), ServeError>>,
    grace: Duration,
) -> anyhow::Result<()> {
    let drained = shutdown.shutdown_with_limit(grace);
    tokio::pin!(drained);
    loop {
        tokio::select! {
            outcome = &mut drained => {
                if let Ok(elapsed) = outcome {
                    tracing::info!(?elapsed, "drained; shutting down");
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
/// a listener, so `STRONGROOM_ADMIN_LISTEN` is not even parsed.
///
/// # Errors
///
/// Fails on config, database, migration, provisioning or password replacement
/// errors, or tracing setup.
pub async fn run_admin(cli: cli::Admin) -> anyhow::Result<()> {
    init_tracing()?;
    let config =
        load_config(
            &cli.config,
            |key| {
                if key == ADMIN_LISTEN_ENV { None } else { env::var_os(key) }
            },
        )?;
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
fn init_tracing() -> anyhow::Result<()> {
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env()
        .context("parsing RUST_LOG")?;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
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
