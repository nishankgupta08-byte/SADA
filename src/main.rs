//! SADA service entry point.
//!
//! Startup order matters: configuration, logging, database migration, then the
//! HTTP listener. A failed migration never exposes an empty API.

use std::sync::Arc;

use sada_application::StoreHandle;
use sada_core::Config;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = Config::from_env()?;
    sada_observability::init_tracing(config.log_format, &config.log_filter);

    let store = sada_database::connect(&config.database_url).await?;
    sada_database::migrate(&store).await?;
    tracing::info!(
        migrations = sada_database::MIGRATOR.migrations.len(),
        "database ready"
    );

    let handle: StoreHandle = Arc::new(store);
    sada_core::run(config, handle).await
}
