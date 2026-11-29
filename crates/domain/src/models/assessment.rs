use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    errors::DomainError,
    values::{
        confidence::Confidence,
        ids::{AssessmentId, EventId, TenantId},
        severity::Severity,
    },
};

/// One explainable contribution to a risk score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskFactor {
    pub id: String,
    pub description: String,
    pub weight: i32,
    pub value: String,
}

impl RiskFactor {
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        description: impl Into<String>,
        weight: i32,
        value: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            description: description.into(),
            weight,
            value: value.into(),
        }
    }
}

/// Explainable, deterministic risk output. It is a review lead, not proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub assessment_id: AssessmentId,
    pub event_id: EventId,
    pub tenant_id: TenantId,
    pub score: u8,
    pub severity: Severity,
    pub confidence: Confidence,
    pub factors: Vec<RiskFactor>,
    pub policy_version: String,
    pub scorer_version: String,
    pub explanation: String,
    pub created_at: OffsetDateTime,
}

impl RiskAssessment {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.score > 100 {
            return Err(DomainError::Validation(
                "risk score must be between 0 and 100".to_owned(),
            ));
        }
        if self.factors.is_empty() {
            return Err(DomainError::Validation(
                "risk assessment requires at least one factor".to_owned(),
            ));
        }
        if self.policy_version.trim().is_empty() || self.scorer_version.trim().is_empty() {
            return Err(DomainError::Validation(
                "risk assessment requires policy and scorer versions".to_owned(),
            ));
        }
        if self.explanation.trim().is_empty() {
            return Err(DomainError::Validation(
                "risk assessment requires an explanation".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::severity::Severity;

    fn assessment() -> RiskAssessment {
        RiskAssessment {
            assessment_id: AssessmentId::new(),
            event_id: EventId::new(),
            tenant_id: TenantId::new(),
            score: 62,
            severity: Severity::High,
            confidence: Confidence::Medium,
            factors: vec![RiskFactor::new("rule:x", "matched rule x", 60, "12")],
            policy_version: "policy-1".to_owned(),
            scorer_version: "sada-risk/1".to_owned(),
            explanation: "score 62 driven by rule x".to_owned(),
            created_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn valid_assessment_passes() {
        assert!(assessment().validate().is_ok());
    }

    #[test]
    fn score_above_one_hundred_is_rejected() {
        let mut item = assessment();
        item.score = 101;
        assert!(item.validate().is_err());
    }

    #[test]
    fn factorless_assessment_is_rejected() {
        let mut item = assessment();
        item.factors.clear();
        assert!(item.validate().is_err());
    }

    #[test]
    fn missing_explanation_is_rejected() {
        let mut item = assessment();
        item.explanation = "   ".to_owned();
        assert!(item.validate().is_err());
    }
}
