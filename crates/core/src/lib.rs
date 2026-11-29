//! Runtime composition for the SADA service.
//!
//! Dependencies are wired here and only here. The domain and application
//! crates never see a socket or a SQL pool.

pub mod config;

pub use config::Config;

use std::sync::Arc;

use sada_api::build_router;
use sada_application::StoreHandle;
use sada_observability::Metrics;
use tokio::net::TcpListener;

/// Bind the HTTP server and run until a termination signal arrives.
pub async fn run(config: Config, store: StoreHandle) -> anyhow::Result<()> {
    let metrics = Arc::new(Metrics::default());
    let state = Arc::new(
        sada_api::AppState::new(
            store,
            metrics,
            config.rate_limit_per_minute,
            config.max_body_bytes,
            &config.version,
        )
        .with_signature_skew(config.signature_skew.as_secs().min(i64::MAX as u64) as i64),
    );
    let app = build_router(state);
    let listener = TcpListener::bind(&config.bind_addr).await?;
    let address = listener.local_addr()?;
    tracing::info!(%address, version = %config.version, "sada listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("sada stopped cleanly");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(error) => {
                    tracing::warn!(%error, "could not install SIGTERM handler; using SIGINT only");
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("SIGINT received");
            }
            _ = terminate.recv() => {
                tracing::info!("SIGTERM received");
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutdown signal received");
    }
}
