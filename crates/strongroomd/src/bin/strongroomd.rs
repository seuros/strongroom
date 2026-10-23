//! `strongroomd`: the public API daemon (`/auth/*`, `/me`, health).

use strongroomd::cli::Public;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    strongroomd::run_public(Public::parse()).await
}
