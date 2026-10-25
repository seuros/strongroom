//! `strongroomd`: the API daemon (`/auth/*`, `/me`, verification and recovery links, the
//! service API, health).

use anyhow::Context as _;
use strongroomd::cli::Public;

fn main() -> anyhow::Result<()> {
    // Service keys leave the environment while the process is single-threaded.
    let boot = strongroomd::boot_public(Public::parse())?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?
        .block_on(strongroomd::run_public(boot))
}
