use serde::{Deserialize, Serialize};

use crate::errors::DomainError;

/// Uncalibrated confidence band.
///
/// This is not a probability. A `High` band means the observation was verified
/// and independently corroborated; it never grants enforcement authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            other => Err(DomainError::Validation(format!(
                "unknown confidence: {other}"
            ))),
        }
    }
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_orders_from_low_to_high() {
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
    }

    #[test]
    fn confidence_round_trips_through_text() {
        for value in [Confidence::Low, Confidence::Medium, Confidence::High] {
            assert_eq!(Confidence::parse(value.as_str()), Ok(value));
        }
        assert!(Confidence::parse("certain").is_err());
    }
}
