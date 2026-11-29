//! Evidence metadata and digest verification.
//!
//! A digest proves that the bytes presented later are the bytes that were
//! registered. It does **not** prove the content is true, complete, or fairly
//! obtained — that is what provenance, review state, and access control are for.
//!
//! SADA stores metadata by default. Content bytes are optional and, when
//! present, live in an encrypted object store outside the primary database.

use sada_domain::{DomainError, EvidenceId, EvidenceMetadata, RepositoryError, TenantId};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// Largest artifact accepted inline by the metadata API. Content upload uses the
/// object-store path instead.
pub const MAX_INLINE_BYTES: i64 = 8 * 1024 * 1024;

/// Allowed retention horizons in days. Open-ended retention is not offered
/// because it conflicts with minimization.
pub const MAX_RETENTION_DAYS: i64 = 3_650;

/// SHA-256 of the artifact bytes, hex encoded.
#[must_use]
pub fn digest_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Constant-time digest comparison against a stored hex digest.
#[must_use]
pub fn verify_digest(bytes: &[u8], expected_hex: &str) -> bool {
    let Ok(expected) = hex::decode(expected_hex) else {
        return false;
    };
    let actual = Sha256::digest(bytes);
    expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual.iter())
            .fold(0_u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Persistence port owned by this module.
#[async_trait::async_trait]
pub trait EvidenceRepository: Send + Sync {
    async fn insert(&self, metadata: &EvidenceMetadata) -> Result<(), RepositoryError>;

    /// Scoped read. Implementations must filter by tenant *and* by the caller's
    /// permitted access scope; a mismatched tenant is reported as not found.
    async fn get(
        &self,
        tenant_id: TenantId,
        evidence_id: EvidenceId,
        access_scope: &str,
    ) -> Result<Option<EvidenceMetadata>, RepositoryError>;

    /// Append a verification result. Verification never mutates the digest.
    async fn record_verification(
        &self,
        tenant_id: TenantId,
        evidence_id: EvidenceId,
        matched: bool,
        checked_at: OffsetDateTime,
    ) -> Result<(), RepositoryError>;
}

/// Validate a metadata registration.
pub fn validate(metadata: &EvidenceMetadata) -> Result<(), DomainError> {
    if metadata.media_type.trim().is_empty() || metadata.media_type.len() > 200 {
        return Err(DomainError::Validation(
            "media_type must be 1..=200 characters".to_owned(),
        ));
    }
    if metadata.size_bytes < 0 || metadata.size_bytes > MAX_INLINE_BYTES {
        return Err(DomainError::Validation(format!(
            "size_bytes must be between 0 and {MAX_INLINE_BYTES}"
        )));
    }
    if metadata.sha256_hex.len() != 64
        || !metadata.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(DomainError::Validation(
            "sha256_hex must be a 64-character hex digest".to_owned(),
        ));
    }
    if metadata.source_ref.trim().is_empty() || metadata.source_ref.len() > 512 {
        return Err(DomainError::Validation(
            "source_ref must be 1..=512 characters".to_owned(),
        ));
    }
    if metadata.access_scope.trim().is_empty() || metadata.access_scope.len() > 100 {
        return Err(DomainError::Validation(
            "access_scope must be 1..=100 characters".to_owned(),
        ));
    }
    if let Some(retention) = metadata.retention_until {
        let max = metadata.created_at + time::Duration::days(MAX_RETENTION_DAYS);
        if retention > max {
            return Err(DomainError::Policy(format!(
                "retention_until exceeds the {MAX_RETENTION_DAYS}-day maximum"
            )));
        }
        if retention <= metadata.created_at {
            return Err(DomainError::Validation(
                "retention_until must be after created_at".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Whether a record is past its retention horizon and eligible for deletion.
#[must_use]
pub fn is_expired(metadata: &EvidenceMetadata, now: OffsetDateTime) -> bool {
    matches!(metadata.retention_until, Some(until) if until <= now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn metadata(now: OffsetDateTime) -> EvidenceMetadata {
        EvidenceMetadata {
            evidence_id: EvidenceId::new(),
            tenant_id: TenantId::new(),
            incident_id: None,
            media_type: "image/png".to_owned(),
            size_bytes: 1_024,
            sha256_hex: digest_bytes(b"evidence"),
            source_ref: "zyrix:attachment:opaque".to_owned(),
            access_scope: "case-review".to_owned(),
            retention_until: Some(now + Duration::days(90)),
            created_at: now,
        }
    }

    #[test]
    fn digest_matches_the_same_bytes() {
        let digest = digest_bytes(b"hello");
        assert!(verify_digest(b"hello", &digest));
        assert!(!verify_digest(b"hellp", &digest));
    }

    #[test]
    fn malformed_digest_fails_closed() {
        assert!(!verify_digest(b"hello", "zzzz"));
        assert!(!verify_digest(b"hello", ""));
    }

    #[test]
    fn valid_metadata_passes() {
        assert!(validate(&metadata(OffsetDateTime::now_utc())).is_ok());
    }

    #[test]
    fn digest_must_be_sha256() {
        let now = OffsetDateTime::now_utc();
        let mut item = metadata(now);
        item.sha256_hex = "abc".to_owned();
        assert!(validate(&item).is_err());
    }

    #[test]
    fn oversized_inline_artifact_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let mut item = metadata(now);
        item.size_bytes = MAX_INLINE_BYTES + 1;
        assert!(validate(&item).is_err());
    }

    #[test]
    fn retention_beyond_the_cap_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let mut item = metadata(now);
        item.retention_until = Some(now + Duration::days(MAX_RETENTION_DAYS + 1));
        assert!(validate(&item).is_err());
    }

    #[test]
    fn retention_in_the_past_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let mut item = metadata(now);
        item.retention_until = Some(now - Duration::days(1));
        assert!(validate(&item).is_err());
    }

    #[test]
    fn expiry_is_reported_from_the_retention_horizon() {
        let now = OffsetDateTime::now_utc();
        let mut item = metadata(now);
        assert!(!is_expired(&item, now));
        item.retention_until = Some(now - Duration::seconds(1));
        assert!(is_expired(&item, now));
    }
}
