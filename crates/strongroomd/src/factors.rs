//! `strongroom-admin factors`: the operator's recovery of a member who lost a
//! second factor or a login. The logic and SQL live in
//! `strongroom_core::auth::admin_factors`; this resolves the namespace and
//! user, and renders `key=value` reports that never carry a secret or subject.

use std::fmt::Write as _;

use anyhow::{Context as _, anyhow};
use strongroom_core::auth::admin_factors::{
    CredentialRevocation, FactorReport, MfaReset, RevokedLogin, list_factors, reset_mfa,
    revoke_credential,
};
use strongroom_core::auth::session::SessionScope;
use strongroom_core::config::Config;
use strongroom_core::db::pool;
use strongroom_core::machines::credential::CredentialState;
use uuid::Uuid;

use crate::cli::FactorsCommand;

/// A command with its namespace resolved and its IDs parsed, before any
/// connection is opened.
#[derive(Debug, PartialEq, Eq)]
enum Request {
    List,
    ResetMfa { apply: bool },
    Revoke { credential: Uuid, apply: bool },
}

fn resolve(
    command: &FactorsCommand,
    config: &Config,
) -> anyhow::Result<(String, SessionScope, Uuid, Request)> {
    let (namespace, user, request) = match command {
        FactorsCommand::List(list) => (&list.namespace, &list.user, Request::List),
        FactorsCommand::ResetMfa(reset) => {
            (&reset.namespace, &reset.user, Request::ResetMfa { apply: reset.apply })
        }
        FactorsCommand::Revoke(revoke) => (
            &revoke.namespace,
            &revoke.user,
            Request::Revoke {
                credential: uuid(&revoke.credential, "--credential")?,
                apply: revoke.apply,
            },
        ),
    };
    let scope = config
        .accounts
        .get(namespace)
        .map(strongroom_core::config::AccountConfig::scope)
        .ok_or_else(|| anyhow!("no namespace `{namespace}` in [accounts]"))?;
    Ok((namespace.clone(), scope, uuid(user, "--user")?, request))
}

pub async fn run(command: FactorsCommand, config: &Config) -> anyhow::Result<()> {
    let (namespace, scope, user, request) = resolve(&command, config)?;
    let pool = pool::connect(&config.database).await.context("connecting to the database")?;
    let result = match request {
        Request::List => {
            list_factors(&pool, scope, user).await.map(|report| listing(&namespace, &report))
        }
        Request::ResetMfa { apply } => {
            reset_mfa(&pool, scope, user, apply).await.map(|done| reset_report(&done, apply))
        }
        Request::Revoke { credential, apply } => {
            revoke_credential(&pool, scope, user, credential, apply)
                .await
                .map(|done| revoke_report(&done, apply))
        }
    };
    pool.close().await;
    let message = result.map_err(|error| anyhow!("{error}"))?;
    println!("{message}");
    Ok(())
}

fn uuid(value: &str, flag: &str) -> anyhow::Result<Uuid> {
    Uuid::try_parse(value).map_err(|_| anyhow!("{flag} must be a UUID"))
}

const fn state(state: CredentialState) -> &'static str {
    match state {
        CredentialState::Active => "active",
        CredentialState::Pending => "pending",
        CredentialState::Revoked => "revoked",
    }
}

const fn yes(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

/// The member's factors, one fact per line; labels and issuers are quoted.
fn listing(namespace: &str, report: &FactorReport) -> String {
    let mut out = format!("user_id={} namespace={namespace}\n", report.user_id);
    match report.totp {
        Some(totp) => {
            let _ = writeln!(
                out,
                "totp: {} credential_id={} created={:.0}",
                state(totp.state),
                totp.credential_id,
                totp.created_at
            );
        }
        None => out.push_str("totp: none\n"),
    }
    let _ = writeln!(out, "recovery_codes: {} unused", report.recovery_codes);
    match report.mfa_locked_until {
        Some(until) => {
            let _ = writeln!(out, "mfa_lock: locked until {until:.0}");
        }
        None => out.push_str("mfa_lock: none\n"),
    }
    let _ = writeln!(out, "password: {}", if report.password { "active" } else { "none" });
    let _ = writeln!(out, "passkeys: {}", report.passkeys.len());
    for key in &report.passkeys {
        let last_used =
            key.last_used_at.map_or_else(|| "never".to_owned(), |at| format!("{at:.0}"));
        let discoverable = key.discoverable.map_or("unknown", yes);
        let attested = key.aaguid.map_or_else(|| "no".to_owned(), |model| model.to_string());
        let _ = writeln!(
            out,
            "  credential_id={} state={} label={:?} created={:.0} last_used={last_used} \
             discoverable={discoverable} attested={attested}",
            key.credential_id,
            state(key.state),
            key.label,
            key.created_at,
        );
    }
    let _ = write!(out, "oidc_links: {}", report.oidc_links.len());
    for link in &report.oidc_links {
        let _ = write!(
            out,
            "\n  identity_id={} credential_id={} issuer={:?} created={:.0}",
            link.identity_id, link.credential_id, link.issuer, link.created_at
        );
    }
    out
}

fn reset_report(reset: &MfaReset, applied: bool) -> String {
    if !reset.changed() {
        return format!(
            "unchanged: user_id={} has no TOTP, recovery codes, waiting challenge or \
             second-factor lock",
            reset.user_id
        );
    }
    let totp = reset.totp.map_or_else(
        || "totp=none".to_owned(),
        |(id, was)| format!("totp={} totp_credential_id={id}", state(was)),
    );
    let mut out = format!(
        "{}: user_id={} {totp} recovery_codes={} challenges={} lock_cleared={}",
        if applied { "reset-mfa" } else { "would-reset-mfa" },
        reset.user_id,
        reset.recovery_codes,
        reset.challenges,
        yes(reset.lock_cleared),
    );
    if reset.remaining_passkeys > 0 {
        let _ = write!(
            out,
            "\nnote: {} active passkey(s) still answer the second-factor prompt; revoke any \
             that were lost too with `strongroom-admin factors revoke`",
            reset.remaining_passkeys
        );
    }
    out
}

fn revoke_report(revoked: &CredentialRevocation, applied: bool) -> String {
    let what = match &revoked.login {
        RevokedLogin::Passkey { label } => format!("kind=passkey label={label:?}"),
        RevokedLogin::Federated { issuer } => {
            format!("kind=oidc identity_id={} issuer={issuer:?}", revoked.identity_id)
        }
    };
    let mut out = format!(
        "{}: user_id={} credential_id={} {what} sessions={} recovery_codes={}",
        if applied { "revoked" } else { "would-revoke" },
        revoked.user_id,
        revoked.credential_id,
        revoked.sessions,
        revoked.recovery_codes,
    );
    if matches!(revoked.login, RevokedLogin::Federated { .. }) {
        let _ = write!(
            out,
            "\nnote: the identity {} tombstoned; the same provider account can be linked again",
            if applied { "is" } else { "would be" },
        );
    }
    if revoked.last_login {
        let _ = write!(
            out,
            "\nwarning: this {} the user's last primary login in the namespace: they cannot \
             sign in {}. A recovery link cannot restore one, because it needs a verified email \
             identity with an active password and the user has none; if the namespace allows \
             OIDC signup, a later sign-in creates a new, separate account",
            if applied { "was" } else { "is" },
            if applied { "any more" } else { "once it is revoked" },
        );
    }
    out
}

#[cfg(test)]
mod tests;
