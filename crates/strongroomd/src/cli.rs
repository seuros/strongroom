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
    DelegationClient(DelegationClient),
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

/// Manage a namespace's delegated-grant clients: preregistered ones (added by
/// the operator, never through the service API) and retirement of any client.
#[derive(Args, Debug)]
pub struct DelegationClient {
    #[usage(subcommand)]
    pub command: DelegationClientCommand,
}

#[derive(Subcommands, Debug)]
pub enum DelegationClientCommand {
    Add(DelegationClientAdd),
    List(DelegationClientList),
    Remove(DelegationClientRemove),
}

/// Preregister a client in a namespace with `[accounts.<name>.delegation]`.
///
/// Its name is shown on the consent page as a verified one. Prints the new
/// client ID, which the operator hands to the client's developer.
#[derive(Args, Debug)]
#[usage(effect = "write", args_override_self = false)]
pub struct DelegationClientAdd {
    /// Namespace (`[accounts.<name>]`)
    #[usage(long, value_name = "NAME")]
    pub namespace: String,
    /// Client name, 1 to 80 characters
    #[usage(long, value_name = "NAME")]
    pub name: String,
    /// Redirect URI, 1 to 5 of them: https, or http on a loopback host
    #[usage(long = "redirect-uri", value_name = "URI")]
    pub redirect_uri: Vec<String>,
}

/// List a namespace's clients, retired ones included until prune removes them.
#[derive(Args, Debug)]
#[usage(effect = "read", args_override_self = false)]
pub struct DelegationClientList {
    /// Namespace (`[accounts.<name>]`)
    #[usage(long, value_name = "NAME")]
    pub namespace: String,
}

/// Retire a client of any origin.
///
/// Its retirement is committed at once and every request of the client is
/// denied from then on; its grants are revoked and its pending codes
/// invalidated by the retirement sweep, which `prune` (and the daemon's own
/// sweeper) run first. The row stays until prune can remove it.
#[derive(Args, Debug)]
#[usage(effect = "write", args_override_self = false)]
pub struct DelegationClientRemove {
    /// Namespace (`[accounts.<name>]`)
    #[usage(long, value_name = "NAME")]
    pub namespace: String,
    /// The client ID to retire
    #[usage(arg, value_name = "CLIENT_ID")]
    pub client_id: String,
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
