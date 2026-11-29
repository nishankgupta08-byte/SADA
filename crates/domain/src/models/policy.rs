use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{errors::DomainError, values::ids::TenantId};

/// Per-tenant detection thresholds. Values are explicit, bounded, and versioned
/// so a stored assessment can name the policy that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantPolicy {
    pub tenant_id: TenantId,
    pub version: String,
    pub mass_mention_threshold: u32,
    pub mass_mention_window_seconds: u32,
    pub join_burst_threshold: u32,
    pub join_burst_window_seconds: u32,
    pub admin_action_threshold: u32,
    pub admin_action_window_seconds: u32,
    pub incident_score_threshold: u8,
    pub alert_score_threshold: u8,
    pub updated_at: OffsetDateTime,
}

impl TenantPolicy {
    /// Conservative defaults. They are detection starting points, not validated
    /// accuracy claims.
    #[must_use]
    pub fn defaults_for(tenant_id: TenantId, now: OffsetDateTime) -> Self {
        Self {
            tenant_id,
            version: "policy-1".to_owned(),
            mass_mention_threshold: 10,
            mass_mention_window_seconds: 60,
            join_burst_threshold: 20,
            join_burst_window_seconds: 60,
            admin_action_threshold: 5,
            admin_action_window_seconds: 300,
            incident_score_threshold: 60,
            alert_score_threshold: 75,
            updated_at: now,
        }
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.version.trim().is_empty() || self.version.len() > 64 {
            return Err(DomainError::Policy(
                "policy version must be 1..=64 characters".to_owned(),
            ));
        }
        for (name, value) in [
            ("mass_mention_threshold", self.mass_mention_threshold),
            ("join_burst_threshold", self.join_burst_threshold),
            ("admin_action_threshold", self.admin_action_threshold),
        ] {
            if value == 0 || value > 1_000_000 {
                return Err(DomainError::Policy(format!(
                    "{name} must be between 1 and 1000000"
                )));
            }
        }
        for (name, value) in [
            (
                "mass_mention_window_seconds",
                self.mass_mention_window_seconds,
            ),
            ("join_burst_window_seconds", self.join_burst_window_seconds),
            (
                "admin_action_window_seconds",
                self.admin_action_window_seconds,
            ),
        ] {
            if value == 0 || value > 86_400 {
                return Err(DomainError::Policy(format!(
                    "{name} must be between 1 and 86400"
                )));
            }
        }
        if self.incident_score_threshold == 0 || self.incident_score_threshold > 100 {
            return Err(DomainError::Policy(
                "incident_score_threshold must be between 1 and 100".to_owned(),
            ));
        }
        if self.alert_score_threshold > 100 || self.alert_score_threshold == 0 {
            return Err(DomainError::Policy(
                "alert_score_threshold must be between 1 and 100".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let policy = TenantPolicy::defaults_for(TenantId::new(), OffsetDateTime::now_utc());
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn zero_threshold_is_rejected() {
        let mut policy = TenantPolicy::defaults_for(TenantId::new(), OffsetDateTime::now_utc());
        policy.join_burst_threshold = 0;
        assert!(policy.validate().is_err());
    }

    #[test]
    fn oversized_window_is_rejected() {
        let mut policy = TenantPolicy::defaults_for(TenantId::new(), OffsetDateTime::now_utc());
        policy.admin_action_window_seconds = 100_000;
        assert!(policy.validate().is_err());
    }
}
