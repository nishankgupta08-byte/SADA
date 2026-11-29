//! Structured logging, metrics, and health reporting.
//!
//! Nothing here knows about business logic. Handlers increment counters and ask
//! for a health report; the platform decides where that output goes.

pub mod health;
pub mod logging;
pub mod metrics;

pub use health::{ComponentHealth, HealthReport, HealthStatus};
pub use logging::{init_tracing, LogFormat};
pub use metrics::{Metrics, MetricsSnapshot};
