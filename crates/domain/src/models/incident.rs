use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    errors::DomainError,
    values::ids::{AssessmentId, GuildId, IncidentId, TenantId, UserId},
    values::severity::Severity,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    #[default]
    Open,
    Acknowledged,
    Closed,
}

impl IncidentStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Closed => "closed",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "open" => Ok(Self::Open),
            "acknowledged" => Ok(Self::Acknowledged),
            "closed" => Ok(Self::Closed),
            other => Err(DomainError::Validation(format!(
                "unknown incident status: {other}"
            ))),
        }
    }

    #[must_use]
    pub fn is_active(self) -> bool {
        !matches!(self, Self::Closed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub incident_id: IncidentId,
    pub tenant_id: TenantId,
    pub guild_id: GuildId,
    pub subject_user_id: Option<UserId>,
    pub status: IncidentStatus,
    pub severity: Severity,
    pub title: String,
    pub summary: String,
    pub dedup_key: String,
    pub risk_assessment_id: AssessmentId,
    pub event_count: i64,
    pub first_seen_at: OffsetDateTime,
    pub last_seen_at: OffsetDateTime,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}
