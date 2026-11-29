use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::values::{ids::TenantId, scope::Scope};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tenant {
    pub tenant_id: TenantId,
    pub name: String,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStatus {
    Active,
    Revoked,
}

impl IdentityStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }

    #[must_use]
    pub fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Authenticated installation identity.
///
/// `secret_hash` is a digest of a high-entropy generated key, never the key
/// itself. There is no field for a Discord token and there must never be one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceIdentity {
    pub identity_id: Uuid,
    pub tenant_id: TenantId,
    pub name: String,
    pub key_id: String,
    pub secret_hash: String,
    pub scopes: Vec<Scope>,
    pub status: IdentityStatus,
    pub created_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
}

impl ServiceIdentity {
    #[must_use]
    pub fn has_scope(&self, scope: Scope) -> bool {
        self.status.is_active() && self.scopes.contains(&scope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> ServiceIdentity {
        ServiceIdentity {
            identity_id: Uuid::nil(),
            tenant_id: TenantId::new(),
            name: "zyrix".to_owned(),
            key_id: "0011223344556677".to_owned(),
            secret_hash: "a".repeat(64),
            scopes: vec![Scope::EventsWrite],
            status: IdentityStatus::Active,
            created_at: OffsetDateTime::now_utc(),
            last_used_at: None,
            revoked_at: None,
        }
    }

    #[test]
    fn active_identity_reports_held_scopes() {
        let item = identity();
        assert!(item.has_scope(Scope::EventsWrite));
        assert!(!item.has_scope(Scope::AuditRead));
    }

    #[test]
    fn revoked_identity_reports_no_scopes() {
        let mut item = identity();
        item.status = IdentityStatus::Revoked;
        assert!(!item.has_scope(Scope::EventsWrite));
    }
}
