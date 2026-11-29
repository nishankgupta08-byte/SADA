//! Frozen clock for deterministic rule evaluation and audit timestamps.

use std::sync::Arc;

use async_trait::async_trait;
use sada_application::Clock;
use time::OffsetDateTime;

/// Always returns the same instant.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock(pub OffsetDateTime);

impl FixedClock {
    #[must_use]
    pub fn at(milliseconds: i64) -> Self {
        Self(
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(milliseconds) * 1_000_000)
                .expect("valid timestamp"),
        )
    }
}

#[async_trait]
impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        self.0
    }
}

/// Shared handle accepted by application services.
#[must_use]
pub fn fixed_clock(at: OffsetDateTime) -> Arc<dyn Clock> {
    Arc::new(FixedClock(at))
}
