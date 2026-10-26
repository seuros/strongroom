//! Command lines of both binaries. Unknown arguments are errors (exit 2), never
//! ignored: `strongroomd --help` must not start a server.

use std::path::PathBuf;

use usage_rs::{Args, Cli, Subcommands};

/// Strongroom daemon: serves `/auth/*`, `/me`, verification and recovery links.
///
/// Also the service API on its own listener when configured, and health
/// endpoints on the loopback admin listener. Refuses to start unless the
/// database schema is exactly the version this build serves and every
/// configured service key is readable.
#[derive(Cli, Debug)]
#[usage(bin = "strongroomd", version, unknown_flags = "error", args_override_self = false)]
pub struct Public {
    /// Configuration file
    #[usage(long, env = "STRONGROOM_CONFIG", default = "strongroom.toml", value_name = "PATH")]
    pub config: PathBuf,
    /// Apply pending schema migrations before serving. Development only: it
    /// needs schema-owner credentials in the internet-facing process; use
    /// `strongroom-admin migrate` in deployments.
    #[usage(long)]
    pub migrate: bool,
}

/// Strongroom operator commands. They use the configured database and never open a
/// listener.
#[derive(Cli, Debug)]
#[usage(bin = "strongroom-admin", version, unknown_flags = "error", args_override_self = false)]
pub struct Admin {
    /// Configuration file
    #[usage(
        long,
        global,
        env = "STRONGROOM_CONFIG",
        default = "strongroom.toml",
        value_name = "PATH"
    )]
    pub config: PathBuf,
    #[usage(subcommand)]
    pub command: AdminCommand,
}

#[derive(Subcommands, Debug)]
pub enum AdminCommand {
    Migrate(Migrate),
    Provision(Provision),
    ReplacePassword(ReplacePassword),
    Prune(Prune),
}

/// Create or upgrade the configured schema. Needs schema-owner credentials;
/// run it before starting or upgrading `strongroomd`.
#[derive(Args, Debug)]
#[usage(effect = "write")]
pub struct Migrate {}

/// Delete retired sessions and old audit events, bounded by `--limit`.
///
/// Sessions past their expiry are recorded as expired first. Run it on a
/// schedule (cron, systemd timer) and repeat while it still reports work,
/// unless `[retention] prune_interval_minutes` has the serving daemon sweep.
#[derive(Args, Debug)]
#[usage(effect = "write", args_override_self = false)]
pub struct Prune {
    /// Maximum rows per class in one sweep
    #[usage(long, default = "10000", value_name = "ROWS")]
    pub limit: u32,
}

/// Import one pre-hashed account from an owner-only document. Previews and
/// rolls back unless `--apply` is given.
#[derive(Args, Debug)]
#[usage(effect = "write", args_override_self = false)]
pub struct Provision {
    /// Provisioning document (TOML, mode 0600)
    #[usage(arg, value_name = "DOCUMENT")]
    pub document: PathBuf,
    /// Commit the import instead of rolling it back
    #[usage(long)]
    pub apply: bool,
}

/// Replace an imported account's password hash from an owner-only document.
///
/// The account is found through the binding `provision` recorded, never by
/// identity. Its active password credential is revoked, which ends the sessions
/// it issued, and a new one holds the hash. Previews and rolls back unless
/// `--apply` is given.
#[derive(Args, Debug)]
#[usage(effect = "write", args_override_self = false)]
pub struct ReplacePassword {
    /// Replacement document (TOML, mode 0600)
    #[usage(arg, value_name = "DOCUMENT")]
    pub document: PathBuf,
    /// Commit the replacement instead of rolling it back
    #[usage(long)]
    pub apply: bool,
}

#[cfg(test)]
mod tests;
