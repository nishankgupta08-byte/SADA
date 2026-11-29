use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::values::ids::{AuditId, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    ServiceIdentity,
    System,
    Operator,
}

impl ActorType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServiceIdentity => "service_identity",
            Self::System => "system",
            Self::Operator => "operator",
        }
    }
}

/// Append-only security-sensitive operation record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub audit_id: AuditId,
    pub tenant_id: TenantId,
    pub actor_type: ActorType,
    /// Opaque actor reference. Never a token, secret, or Discord credential.
    pub actor_id: String,
    pub action: String,
    pub object_type: String,
    pub object_id: String,
    pub outcome: String,
    pub request_id: String,
    pub occurred_at: OffsetDateTime,
    /// Hash of the previous record in this tenant's audit chain. Empty for the
    /// first record.
    pub prev_hash: String,
    /// Hash over this record's fields and `prev_hash`. Makes silent edits and
    /// deletions detectable; it does not make the log immutable by itself.
    pub record_hash: String,
    /// Minimal structured metadata. Must never contain secrets or message content.
    pub metadata: serde_json::Value,
}
