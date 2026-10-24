//! Operator-only local import. Database authority comes from `STRONGROOM_CONFIG`;
//! this never opens a listener or adds an HTTP mutation endpoint.

use std::path::Path;

use anyhow::Context as _;
use strongroom_core::auth::provision::{ProvisionRequest, provision_password};
use strongroom_core::config::Config;
use strongroom_core::db::pool;

use crate::document;

pub async fn run(path: &Path, apply: bool, config: &Config) -> anyhow::Result<()> {
    let request = document::read(path, "provisioning document", ProvisionRequest::from_toml)?;
    let pool = pool::connect(&config.database).await.context("connecting to provisioning DB")?;
    // No automatic migrations here: a preview must not commit schema changes.
    let result = provision_password(&pool, &request, apply).await;
    pool.close().await;
    let receipt = result.map_err(|error| anyhow::anyhow!("{error}"))?;
    if apply {
        let status = if receipt.created { "created" } else { "already-present" };
        println!(
            "{status} user_id={} identity_id={} credential_id={}",
            receipt.user_id, receipt.identity_id, receipt.credential_id
        );
    } else {
        let status = if receipt.created { "would-create" } else { "already-present" };
        println!("dry-run: {status}; transaction rolled back");
    }
    Ok(())
}
