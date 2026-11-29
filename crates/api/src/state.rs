//! Shared HTTP process state.

use std::sync::Arc;
use std::time::Duration;

use sada_application::{Clock, IngestService, StoreHandle, SystemClock};
use sada_observability::Metrics;
use sada_security::RateLimiter;

/// Everything a request handler needs. Constructed once at startup.
pub struct AppState {
    pub store: StoreHandle,
    pub ingest: Arc<IngestService>,
    pub metrics: Arc<Metrics>,
    pub rate_limiter: Arc<RateLimiter>,
    pub clock: Arc<dyn Clock>,
    pub version: String,
    pub max_body_bytes: usize,
    pub signature_skew_seconds: i64,
}

impl AppState {
    #[must_use]
    pub fn new(
        store: StoreHandle,
        metrics: Arc<Metrics>,
        rate_limit_per_minute: u32,
        max_body_bytes: usize,
        version: impl Into<String>,
    ) -> Self {
        Self::with_clock(
            store,
            metrics,
            rate_limit_per_minute,
            max_body_bytes,
            version,
            Arc::new(SystemClock),
        )
    }

    #[must_use]
    pub fn with_clock(
        store: StoreHandle,
        metrics: Arc<Metrics>,
        rate_limit_per_minute: u32,
        max_body_bytes: usize,
        version: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let ingest = Arc::new(IngestService::new(store.clone(), clock.clone()));
        Self {
            store,
            ingest,
            metrics,
            rate_limiter: Arc::new(RateLimiter::new(
                rate_limit_per_minute.max(1),
                Duration::from_secs(60),
            )),
            clock,
            version: version.into(),
            max_body_bytes,
            signature_skew_seconds: sada_security::MAX_SIGNATURE_SKEW_SECONDS,
        }
    }

    /// Override the accepted request-signature skew window.
    #[must_use]
    pub fn with_signature_skew(mut self, seconds: i64) -> Self {
        self.signature_skew_seconds = seconds.max(0);
        self
    }
}
