use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

/// Process-local counters.
///
/// These are deliberately plain atomics: no exporter, no global registry, no
/// hidden background task. A deployment scrapes `/health/ready` or wraps this in
/// whatever collector it already runs.
#[derive(Debug, Default)]
pub struct Metrics {
    pub http_requests: AtomicU64,
    pub http_rejections: AtomicU64,
    pub auth_failures: AtomicU64,
    pub rate_limited: AtomicU64,
    pub events_ingested: AtomicU64,
    pub events_duplicate: AtomicU64,
    pub assessments_created: AtomicU64,
    pub incidents_opened: AtomicU64,
    pub incidents_updated: AtomicU64,
    pub notifications_created: AtomicU64,
    pub detections_matched: AtomicU64,
    pub in_flight: AtomicI64,
}

/// Serializable view of [`Metrics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub http_requests: u64,
    pub http_rejections: u64,
    pub auth_failures: u64,
    pub rate_limited: u64,
    pub events_ingested: u64,
    pub events_duplicate: u64,
    pub assessments_created: u64,
    pub incidents_opened: u64,
    pub incidents_updated: u64,
    pub notifications_created: u64,
    pub detections_matched: u64,
    pub in_flight: i64,
}

impl Metrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(counter: &AtomicU64, value: u64) {
        counter.fetch_add(value, Ordering::Relaxed);
    }

    /// RAII guard for the in-flight gauge. Dropping it always decrements, so a
    /// panicking handler cannot leak a permanently elevated gauge.
    pub fn track_in_flight(&self) -> InFlightGuard<'_> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        InFlightGuard { metrics: self }
    }

    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            http_requests: self.http_requests.load(Ordering::Relaxed),
            http_rejections: self.http_rejections.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            events_ingested: self.events_ingested.load(Ordering::Relaxed),
            events_duplicate: self.events_duplicate.load(Ordering::Relaxed),
            assessments_created: self.assessments_created.load(Ordering::Relaxed),
            incidents_opened: self.incidents_opened.load(Ordering::Relaxed),
            incidents_updated: self.incidents_updated.load(Ordering::Relaxed),
            notifications_created: self.notifications_created.load(Ordering::Relaxed),
            detections_matched: self.detections_matched.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed),
        }
    }
}

/// Decrements the in-flight gauge when dropped.
pub struct InFlightGuard<'a> {
    metrics: &'a Metrics,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.metrics.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_accumulate() {
        let metrics = Metrics::default();
        Metrics::inc(&metrics.http_requests);
        Metrics::add(&metrics.events_ingested, 5);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.http_requests, 1);
        assert_eq!(snapshot.events_ingested, 5);
    }

    #[test]
    fn in_flight_returns_to_zero_after_the_guard_drops() {
        let metrics = Metrics::default();
        {
            let _guard = metrics.track_in_flight();
            assert_eq!(metrics.snapshot().in_flight, 1);
        }
        assert_eq!(metrics.snapshot().in_flight, 0);
    }
}
