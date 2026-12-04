//! `strongroom-admin delegation-client`: the operator's side of delegated
//! grants. Preregistered clients exist only through here (the service API
//! always registers dynamic ones), and `remove` retires a client of any origin.

use anyhow::{Context as _, anyhow};
use strongroom_core::auth::delegation::{
    Client, ClientOrigin, Registration, Retirement, list_clients, register_client, retire_client,
};
use strongroom_core::auth::session::SessionScope;
use strongroom_core::config::{Config, DelegationConfig};
use strongroom_core::db::pool;
use uuid::Uuid;

use crate::cli::DelegationClientCommand;

pub async fn run(command: DelegationClientCommand, config: &Config) -> anyhow::Result<()> {
    let namespace = match &command {
        DelegationClientCommand::Add(add) => add.namespace.clone(),
        DelegationClientCommand::List(list) => list.namespace.clone(),
        DelegationClientCommand::Remove(remove) => remove.namespace.clone(),
    };
    let (scope, policy) = delegating(config, &namespace)?;
    let pool = pool::connect(&config.database).await.context("connecting to the database")?;
    let result = match command {
        DelegationClientCommand::Add(add) => register_client(
            &pool,
            scope,
            policy,
            ClientOrigin::Preregistered,
            &add.name,
            &add.redirect_uri,
        )
        .await
        .map(|registered| match registered {
            Registration::Registered(client) => Ok(format!(
                "registered client_id={} origin=preregistered name={:?}",
                client.client_id, client.name
            )),
            Registration::QuotaExceeded | Registration::Closed => {
                Err(anyhow!("a preregistered client was refused a dynamic budget"))
            }
        }),
        DelegationClientCommand::List(_) => {
            list_clients(&pool, scope).await.map(|clients| Ok(listing(&clients)))
        }
        DelegationClientCommand::Remove(remove) => {
            let client_id = Uuid::try_parse(&remove.client_id)
                .map_err(|_| anyhow!("CLIENT_ID must be a UUID"))?;
            retire_client(&pool, scope, client_id).await.map(|retired| match retired {
                Retirement::Retired => Ok(format!(
                    "retired client_id={client_id}: every request of the client is denied from \
                     now on; its grants are revoked and its pending codes invalidated by the \
                     retirement sweep, which the next `strongroom-admin prune` (or the daemon's \
                     own sweeper) runs first. The row stays until prune removes it."
                )),
                Retirement::AlreadyRetired => Ok(format!(
                    "unchanged: client_id={client_id} is already retired; `prune` finishes its \
                     retirement sweep"
                )),
                Retirement::NotFound => {
                    Err(anyhow!("no client {client_id} in namespace `{namespace}`"))
                }
            })
        }
    };
    pool.close().await;
    let message = result.map_err(|error| anyhow!("{error}"))??;
    println!("{message}");
    Ok(())
}

/// The namespace's scope and policy, when it keeps delegated grants.
fn delegating<'a>(
    config: &'a Config,
    namespace: &str,
) -> anyhow::Result<(SessionScope, &'a DelegationConfig)> {
    let account = config
        .accounts
        .get(namespace)
        .ok_or_else(|| anyhow!("no namespace `{namespace}` in [accounts]"))?;
    let policy = account.delegation.as_ref().ok_or_else(|| {
        anyhow!("namespace `{namespace}` has no [accounts.{namespace}.delegation]")
    })?;
    Ok((account.scope(), policy))
}

/// One line per client: ID, origin, state, name, redirect URIs.
fn listing(clients: &[Client]) -> String {
    if clients.is_empty() {
        return "no clients".to_owned();
    }
    clients
        .iter()
        .map(|client| {
            let state = if client.retired_at.is_some() { "retired" } else { "active" };
            format!(
                "{} {} {state} {:?} {}",
                client.client_id,
                client.origin.as_str(),
                client.name,
                client.redirect_uris.join(" ")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests;
