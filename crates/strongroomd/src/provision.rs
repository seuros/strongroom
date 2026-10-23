//! Operator-only local import. Database authority comes from `STRONGROOM_CONFIG`;
//! this never opens a listener or adds an HTTP mutation endpoint.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context as _, bail};
use strongroom_core::auth::provision::{MAX_DOCUMENT_BYTES, ProvisionRequest, provision_password};
use strongroom_core::config::Config;
use strongroom_core::db::pool;
use zeroize::Zeroizing;

fn read_request(path: &Path) -> anyhow::Result<ProvisionRequest> {
    let file = File::open(path).context("opening provisioning document")?;
    let metadata = file.metadata().context("reading provisioning metadata")?;
    if !metadata.is_file() {
        bail!("provisioning document must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("provisioning document must not grant group or other permissions");
        }
    }
    let mut document = Zeroizing::new(String::new());
    file.take((MAX_DOCUMENT_BYTES + 1) as u64)
        .read_to_string(&mut document)
        .context("reading provisioning document")?;
    // Do not retain TOML diagnostics or input in an anyhow source chain.
    ProvisionRequest::from_toml(&document).map_err(|error| anyhow::anyhow!("{error}"))
}

pub async fn run(path: &Path, apply: bool, config: &Config) -> anyhow::Result<()> {
    let request = read_request(path)?;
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

#[cfg(test)]
mod tests;
