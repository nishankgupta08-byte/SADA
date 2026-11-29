use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{
    errors::DomainError,
    values::ids::{EvidenceId, IncidentId, TenantId},
};

/// Metadata for an evidence artifact.
///
/// The bytes stay outside the primary table. This record proves which digest was
/// registered and under what access and retention terms — it does not prove the
/// content is true or complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceMetadata {
    pub evidence_id: EvidenceId,
    pub tenant_id: TenantId,
    pub incident_id: Option<IncidentId>,
    pub media_type: String,
    pub size_bytes: i64,
    /// Lowercase SHA-256 hex digest of the registered bytes.
    pub sha256_hex: String,
    pub source_ref: String,
    pub access_scope: String,
    pub retention_until: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

impl EvidenceMetadata {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.media_type.trim().is_empty() {
            return Err(DomainError::Validation(
                "media_type cannot be empty".to_owned(),
            ));
        }
        if self.size_bytes < 0 {
            return Err(DomainError::Validation(
                "size_bytes cannot be negative".to_owned(),
            ));
        }
        if self.sha256_hex.len() != 64 {
            return Err(DomainError::Validation(
                "sha256_hex must be a 64-character digest".to_owned(),
            ));
        }
        Ok(())
    }
}
