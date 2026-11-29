use serde::{Deserialize, Serialize};

use crate::errors::DomainError;

/// Provenance/review lifecycle of a record. This is not a finding of guilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    #[default]
    Unverified,
    Verified,
    Reviewed,
    Disputed,
    Reversed,
}

impl EvidenceStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Verified => "verified",
            Self::Reviewed => "reviewed",
            Self::Disputed => "disputed",
            Self::Reversed => "reversed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "unverified" => Ok(Self::Unverified),
            "verified" => Ok(Self::Verified),
            "reviewed" => Ok(Self::Reviewed),
            "disputed" => Ok(Self::Disputed),
            "reversed" => Ok(Self::Reversed),
            other => Err(DomainError::Validation(format!(
                "unknown evidence status: {other}"
            ))),
        }
    }

    /// Reversed evidence never contributes to active scoring.
    #[must_use]
    pub fn contributes_to_active_scoring(self) -> bool {
        !matches!(self, Self::Reversed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reversed_evidence_is_excluded() {
        assert!(!EvidenceStatus::Reversed.contributes_to_active_scoring());
        assert!(EvidenceStatus::Verified.contributes_to_active_scoring());
    }

    #[test]
    fn unknown_status_is_rejected() {
        assert!(EvidenceStatus::parse("probably").is_err());
    }

    #[test]
    fn status_round_trips_through_text() {
        for status in [
            EvidenceStatus::Unverified,
            EvidenceStatus::Verified,
            EvidenceStatus::Reviewed,
            EvidenceStatus::Disputed,
            EvidenceStatus::Reversed,
        ] {
            assert_eq!(EvidenceStatus::parse(status.as_str()), Ok(status));
        }
    }
}
