//! Owner-only operator documents: provisioning imports and password replacements.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context as _, bail};
use strongroom_core::auth::provision::MAX_DOCUMENT_BYTES;
use zeroize::Zeroizing;

/// Reads `path` as a private regular file of bounded size and parses it with
/// `parse`. `what` names the document in refusals.
pub fn read<T, E: fmt::Display>(
    path: &Path,
    what: &str,
    parse: impl FnOnce(&str) -> Result<T, E>,
) -> anyhow::Result<T> {
    let file = File::open(path).with_context(|| format!("opening {what}"))?;
    let metadata = file.metadata().with_context(|| format!("reading {what} metadata"))?;
    if !metadata.is_file() {
        bail!("{what} must be a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("{what} must not grant group or other permissions");
        }
    }
    let mut document = Zeroizing::new(String::new());
    file.take((MAX_DOCUMENT_BYTES + 1) as u64)
        .read_to_string(&mut document)
        .with_context(|| format!("reading {what}"))?;
    // Do not retain TOML diagnostics or input in an anyhow source chain.
    parse(&document).map_err(|error| anyhow::anyhow!("{error}"))
}

#[cfg(test)]
mod tests;
