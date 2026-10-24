//! `strongroom-admin`: trusted local operator commands (migrations, provisioning,
//! password replacement, pruning).

use strongroomd::cli::Admin;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    strongroomd::run_admin(Admin::parse()).await
}
