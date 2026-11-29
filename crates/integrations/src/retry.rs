//! Bounded retry policy for the adapter's polling loop.

use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u8,
    pub base_delay: Duration,
    pub max_delay: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
        }
    }
}

impl RetryPolicy {
    #[must_use]
    pub fn delay_for(&self, attempt: u8) -> Duration {
        backoff_delay(attempt, self.base_delay, self.max_delay)
    }
}

/// Exponential backoff with full jitter bounds and a hard cap.
#[must_use]
pub fn backoff_delay(attempt: u8, base: Duration, cap: Duration) -> Duration {
    let exponent = attempt.min(16) as u32;
    let multiplier = 1_u32.checked_shl(exponent).unwrap_or(u32::MAX);
    let nanos = base.as_nanos().saturating_mul(multiplier as u128);
    let capped = nanos.min(cap.as_nanos());
    Duration::from_nanos(u64::try_from(capped).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_grows_then_caps() {
        let policy = RetryPolicy::default();
        assert_eq!(policy.delay_for(0), Duration::from_millis(250));
        assert_eq!(policy.delay_for(1), Duration::from_millis(500));
        assert!(policy.delay_for(12) <= policy.max_delay);
    }
}
