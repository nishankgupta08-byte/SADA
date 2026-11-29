use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    errors::DomainError,
    values::confidence::Confidence,
    values::ids::{IntelligenceId, TenantId},
    values::severity::Severity,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorType {
    Domain,
    Url,
    FileSha256,
    DiscordUser,
}

impl IndicatorType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Url => "url",
            Self::FileSha256 => "file_sha256",
            Self::DiscordUser => "discord_user",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "domain" => Ok(Self::Domain),
            "url" => Ok(Self::Url),
            "file_sha256" => Ok(Self::FileSha256),
            "discord_user" => Ok(Self::DiscordUser),
            other => Err(DomainError::Validation(format!(
                "unknown indicator_type: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntelligenceStatus {
    Active,
    Revoked,
    Expired,
}

impl IntelligenceStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }

    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Effective lifecycle state derived from stored fields and the current time.
#[must_use]
pub fn effective_intelligence_status(
    stored_status: IntelligenceStatus,
    expires_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> IntelligenceStatus {
    if stored_status == IntelligenceStatus::Revoked {
        return IntelligenceStatus::Revoked;
    }
    match expires_at {
        Some(expiry) if expiry <= now => IntelligenceStatus::Expired,
        _ => stored_status,
    }
}

/// Tenant-scoped intelligence indicator with provenance and lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntelligenceRecord {
    pub intelligence_id: IntelligenceId,
    pub tenant_id: TenantId,
    pub indicator_type: IndicatorType,
    /// SHA-256 hex of the normalized indicator value.
    pub indicator_hash: String,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub source: String,
    pub provenance: String,
    pub status: IntelligenceStatus,
    pub first_seen_at: OffsetDateTime,
    pub expires_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl IntelligenceRecord {
    #[must_use]
    pub fn effective_status(&self, now: OffsetDateTime) -> IntelligenceStatus {
        effective_intelligence_status(self.status, self.expires_at, now)
    }

    #[must_use]
    pub fn is_current(&self, now: OffsetDateTime) -> bool {
        self.effective_status(now) == IntelligenceStatus::Active
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    #[test]
    fn expiry_and_revocation_override_active_state() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            effective_intelligence_status(
                IntelligenceStatus::Active,
                Some(now - Duration::seconds(1)),
                now
            ),
            IntelligenceStatus::Expired
        );
        assert_eq!(
            effective_intelligence_status(
                IntelligenceStatus::Revoked,
                Some(now + Duration::days(1)),
                now
            ),
            IntelligenceStatus::Revoked
        );
        assert_eq!(
            effective_intelligence_status(
                IntelligenceStatus::Active,
                Some(now + Duration::days(1)),
                now
            ),
            IntelligenceStatus::Active
        );
    }
}
