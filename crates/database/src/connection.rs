//! Connection and migration management.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;

use crate::MIGRATOR;

#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[must_use]
    pub fn pool(&self) -> PgPool {
        self.pool.clone()
    }

    #[must_use]
    pub fn pool_ref(&self) -> &PgPool {
        &self.pool
    }
}

/// Connect with bounded pools and a short acquire timeout. A slow database must
/// fail a request, not hold every worker indefinitely.
pub async fn connect(url: &str) -> Result<PgStore, sqlx::Error> {
    let options: PgConnectOptions = url.parse()?;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with(options)
        .await?;
    Ok(PgStore::new(pool))
}

/// Apply all checked-in migrations. The migrator is idempotent.
pub async fn migrate(store: &PgStore) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(store.pool_ref()).await
}
