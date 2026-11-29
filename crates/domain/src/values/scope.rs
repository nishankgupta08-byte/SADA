use serde::{Deserialize, Serialize};

use crate::errors::DomainError;

/// Least-privilege API scopes.
///
/// Tenant authority always comes from the authenticated identity row, never from
/// a request body. Scopes bound what an identity may attempt; object-level
/// checks still run afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scope {
    #[serde(rename = "events:write")]
    EventsWrite,
    #[serde(rename = "events:read")]
    EventsRead,
    #[serde(rename = "assessments:write")]
    AssessmentsWrite,
    #[serde(rename = "incidents:read")]
    IncidentsRead,
    #[serde(rename = "incidents:write")]
    IncidentsWrite,
    #[serde(rename = "intelligence:read")]
    IntelligenceRead,
    #[serde(rename = "intelligence:write")]
    IntelligenceWrite,
    #[serde(rename = "notifications:read")]
    NotificationsRead,
    #[serde(rename = "notifications:ack")]
    NotificationsAck,
    #[serde(rename = "evidence:write")]
    EvidenceWrite,
    #[serde(rename = "evidence:read")]
    EvidenceRead,
    #[serde(rename = "audit:read")]
    AuditRead,
    #[serde(rename = "admin")]
    Admin,
}

impl Scope {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EventsWrite => "events:write",
            Self::EventsRead => "events:read",
            Self::AssessmentsWrite => "assessments:write",
            Self::IncidentsRead => "incidents:read",
            Self::IncidentsWrite => "incidents:write",
            Self::IntelligenceRead => "intelligence:read",
            Self::IntelligenceWrite => "intelligence:write",
            Self::NotificationsRead => "notifications:read",
            Self::NotificationsAck => "notifications:ack",
            Self::EvidenceWrite => "evidence:write",
            Self::EvidenceRead => "evidence:read",
            Self::AuditRead => "audit:read",
            Self::Admin => "admin",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "events:write" => Ok(Self::EventsWrite),
            "events:read" => Ok(Self::EventsRead),
            "assessments:write" => Ok(Self::AssessmentsWrite),
            "incidents:read" => Ok(Self::IncidentsRead),
            "incidents:write" => Ok(Self::IncidentsWrite),
            "intelligence:read" => Ok(Self::IntelligenceRead),
            "intelligence:write" => Ok(Self::IntelligenceWrite),
            "notifications:read" => Ok(Self::NotificationsRead),
            "notifications:ack" => Ok(Self::NotificationsAck),
            "evidence:write" => Ok(Self::EvidenceWrite),
            "evidence:read" => Ok(Self::EvidenceRead),
            "audit:read" => Ok(Self::AuditRead),
            "admin" => Ok(Self::Admin),
            other => Err(DomainError::Validation(format!("unknown scope: {other}"))),
        }
    }

    /// Every scope an installation may hold. `Admin` is excluded on purpose:
    /// installation keys are never operator keys.
    #[must_use]
    pub fn all() -> &'static [Scope] {
        &[
            Self::EventsWrite,
            Self::EventsRead,
            Self::AssessmentsWrite,
            Self::IncidentsRead,
            Self::IncidentsWrite,
            Self::IntelligenceRead,
            Self::IntelligenceWrite,
            Self::NotificationsRead,
            Self::NotificationsAck,
            Self::EvidenceWrite,
            Self::EvidenceRead,
            Self::AuditRead,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_round_trip_through_text() {
        for scope in Scope::all() {
            assert_eq!(Scope::parse(scope.as_str()), Ok(*scope));
        }
    }

    #[test]
    fn installation_scopes_exclude_admin() {
        assert!(!Scope::all().contains(&Scope::Admin));
    }

    #[test]
    fn unknown_scope_is_rejected() {
        assert!(Scope::parse("root").is_err());
    }
}
