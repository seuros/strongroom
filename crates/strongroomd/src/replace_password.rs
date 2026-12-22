//! Operator-only password replacement, for an imported account located through
//! its provisioning binding, a member located by username or an account
//! located by its registration binding. Same authority
//! and document rules as `provision`.

use std::path::Path;

use anyhow::Context as _;
use strongroom_core::auth::replacement::{
    PasswordReplacement, ReplacementOutcome, replace_password,
};
use strongroom_core::config::Config;
use strongroom_core::db::pool;

use crate::document;

pub async fn run(path: &Path, apply: bool, config: &Config) -> anyhow::Result<()> {
    let request = document::read(path, "replacement document", PasswordReplacement::from_toml)?;
    let pool = pool::connect(&config.database).await.context("connecting to replacement DB")?;
    // No automatic migrations here: a preview must not commit schema changes.
    let result = replace_password(&pool, &request, apply).await;
    pool.close().await;
    let outcome = result.map_err(|error| anyhow::anyhow!("{error}"))?;
    println!("{}", report(outcome, apply));
    Ok(())
}

/// One line of `key=uuid` tokens. A preview never names the new credential,
/// whose ID was rolled back with it.
fn report(outcome: ReplacementOutcome, applied: bool) -> String {
    match outcome {
        ReplacementOutcome::Unchanged { user_id, identity_id, credential_id } => format!(
            "unchanged: user_id={user_id} identity_id={identity_id} credential_id={credential_id}"
        ),
        ReplacementOutcome::Replaced { user_id, identity_id, .. } if !applied => {
            format!("would-replace: user_id={user_id} identity_id={identity_id}")
        }
        ReplacementOutcome::Replaced {
            user_id,
            identity_id,
            credential_id,
            revoked_credential_id,
        } => format!(
            "replaced: user_id={user_id} identity_id={identity_id} \
             credential_id={credential_id} revoked_credential_id={revoked_credential_id}"
        ),
    }
}

#[cfg(test)]
mod tests;
