//! Threat intelligence records: normalization, provenance, and lifecycle.
//!
//! Indicators are stored as hashes, never as plaintext values, so a database
//! read cannot enumerate the accused. A record's usefulness is bounded by
//! `expires_at` and can be withdrawn with `revoked_at`; both are enforced at
//! read time rather than trusting a stored status column.

use sada_domain::{
    effective_intelligence_status, DomainError, IndicatorType, IntelligenceId, IntelligenceRecord,
    IntelligenceStatus, RepositoryError, TenantId,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

/// Maximum accepted plaintext indicator length before normalization.
pub const MAX_INDICATOR_LEN: usize = 2_048;

/// Normalize an indicator so equivalent spellings hash identically.
///
/// Normalization is intentionally conservative: it lowercases, trims, and
/// removes a trailing dot on domains. It does not follow redirects, resolve DNS,
/// or "repair" a URL — that would change which indicator is being recorded.
pub fn normalize(indicator_type: IndicatorType, raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Validation(
            "indicator value cannot be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_INDICATOR_LEN {
        return Err(DomainError::Validation(format!(
            "indicator exceeds {MAX_INDICATOR_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(DomainError::Validation(
            "indicator contains control characters".to_owned(),
        ));
    }

    let normalized = match indicator_type {
        IndicatorType::Domain => trimmed.trim_end_matches('.').to_ascii_lowercase(),
        IndicatorType::Url => {
            let lower = trimmed.to_ascii_lowercase();
            match lower.split_once('#') {
                Some((head, _)) => head.to_owned(),
                None => lower,
            }
        }
        IndicatorType::FileSha256 => {
            let lower = trimmed.to_ascii_lowercase();
            if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(DomainError::Validation(
                    "file_sha256 indicators must be 64 hex characters".to_owned(),
                ));
            }
            lower
        }
        IndicatorType::DiscordUser => {
            if !trimmed.bytes().all(|b| b.is_ascii_digit()) || trimmed.len() > 20 {
                return Err(DomainError::Validation(
                    "discord_user indicators must be a snowflake".to_owned(),
                ));
            }
            trimmed.to_owned()
        }
    };

    if normalized.is_empty() {
        return Err(DomainError::Validation(
            "indicator is empty after normalization".to_owned(),
        ));
    }
    Ok(normalized)
}

/// SHA-256 of the normalized value, hex encoded.
pub fn indicator_hash(normalized: &str) -> String {
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

/// Persistence port owned by this module.
#[async_trait::async_trait]
pub trait IntelligenceRepository: Send + Sync {
    /// Current (non-revoked, non-expired) records for one indicator.
    async fn find_current(
        &self,
        tenant_id: TenantId,
        indicator_type: IndicatorType,
        indicator_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Vec<IntelligenceRecord>, RepositoryError>;

    async fn insert(&self, record: &IntelligenceRecord) -> Result<(), RepositoryError>;

    /// Revoke a record. Idempotent: revoking an already-revoked record is a
    /// no-op that preserves the original timestamp.
    async fn revoke(
        &self,
        tenant_id: TenantId,
        intelligence_id: IntelligenceId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<IntelligenceRecord, RepositoryError>;
}

/// Look up current intelligence for a plaintext indicator.
///
/// Returns an empty vector when nothing current exists. Callers must treat that
/// as "no known intelligence", never as "safe".
pub async fn lookup(
    repository: &dyn IntelligenceRepository,
    tenant_id: TenantId,
    indicator_type: IndicatorType,
    raw_indicator: &str,
    now: OffsetDateTime,
) -> Result<Vec<IntelligenceRecord>, DomainError> {
    let normalized = normalize(indicator_type, raw_indicator)?;
    let hash = indicator_hash(&normalized);
    repository
        .find_current(tenant_id, indicator_type, &hash, now)
        .await
        .map_err(|error| DomainError::Validation(format!("intelligence lookup failed: {error}")))
}

/// Reject records that cannot be trusted or would never be usable.
pub fn validate_record(record: &IntelligenceRecord) -> Result<(), DomainError> {
    if record.indicator_hash.len() != 64
        || !record.indicator_hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(DomainError::Validation(
            "indicator_hash must be a 64-character hex digest".to_owned(),
        ));
    }
    if record.source.trim().is_empty() || record.source.len() > 512 {
        return Err(DomainError::Validation(
            "intelligence source must be 1..=512 characters".to_owned(),
        ));
    }
    if record.provenance.trim().is_empty() {
        return Err(DomainError::Validation(
            "intelligence requires provenance".to_owned(),
        ));
    }
    if record.category.trim().is_empty() || record.category.len() > 100 {
        return Err(DomainError::Validation(
            "intelligence category must be 1..=100 characters".to_owned(),
        ));
    }
    if let Some(expiry) = record.expires_at {
        if expiry <= record.created_at {
            return Err(DomainError::Validation(
                "expires_at must be after created_at".to_owned(),
            ));
        }
    }
    if record.status == IntelligenceStatus::Revoked && record.revoked_at.is_none() {
        return Err(DomainError::Validation(
            "revoked intelligence requires revoked_at".to_owned(),
        ));
    }
    Ok(())
}

/// Whether a stored record may inform a current assessment.
#[must_use]
pub fn is_usable(record: &IntelligenceRecord, now: OffsetDateTime) -> bool {
    effective_intelligence_status(record.status, record.expires_at, now)
        == IntelligenceStatus::Active
}

#[cfg(test)]
mod tests {
    use super::*;
    use sada_domain::{Confidence, Severity};
    use time::Duration;

    fn record(now: OffsetDateTime) -> IntelligenceRecord {
        IntelligenceRecord {
            intelligence_id: IntelligenceId::new(),
            tenant_id: TenantId::new(),
            indicator_type: IndicatorType::Domain,
            indicator_hash: indicator_hash("evil.example"),
            category: "phishing".to_owned(),
            severity: Severity::High,
            confidence: Confidence::Medium,
            source: "partner-feed".to_owned(),
            provenance: "feed:abc:row:19".to_owned(),
            status: IntelligenceStatus::Active,
            first_seen_at: now,
            expires_at: Some(now + Duration::days(30)),
            revoked_at: None,
            created_at: now,
        }
    }

    #[test]
    fn domains_normalize_case_and_trailing_dot() {
        assert_eq!(
            normalize(IndicatorType::Domain, "  Evil.Example.  ").unwrap(),
            "evil.example"
        );
    }

    #[test]
    fn urls_drop_fragments_but_keep_query() {
        assert_eq!(
            normalize(IndicatorType::Url, "HTTPS://Evil.Example/a?b=1#frag").unwrap(),
            "https://evil.example/a?b=1"
        );
    }

    #[test]
    fn file_hashes_must_be_sha256_hex() {
        assert!(normalize(IndicatorType::FileSha256, &"a".repeat(64)).is_ok());
        assert!(normalize(IndicatorType::FileSha256, "abc").is_err());
        assert!(normalize(IndicatorType::FileSha256, &"z".repeat(64)).is_err());
    }

    #[test]
    fn discord_users_must_be_snowflakes() {
        assert!(normalize(IndicatorType::DiscordUser, "123456789012345678").is_ok());
        assert!(normalize(IndicatorType::DiscordUser, "not-a-snowflake").is_err());
    }

    #[test]
    fn control_characters_are_rejected() {
        assert!(normalize(IndicatorType::Domain, "evil\u{0}.example").is_err());
    }

    #[test]
    fn hash_is_stable_across_case_variants() {
        let a = indicator_hash(&normalize(IndicatorType::Domain, "Evil.Example").unwrap());
        let b = indicator_hash(&normalize(IndicatorType::Domain, "evil.example").unwrap());
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn expired_records_are_not_usable() {
        let now = OffsetDateTime::now_utc();
        let mut item = record(now);
        item.expires_at = Some(now - Duration::seconds(1));
        assert!(!is_usable(&item, now));
    }

    #[test]
    fn revoked_records_are_not_usable() {
        let now = OffsetDateTime::now_utc();
        let mut item = record(now);
        item.status = IntelligenceStatus::Revoked;
        item.revoked_at = Some(now);
        assert!(!is_usable(&item, now));
    }

    #[test]
    fn valid_record_passes_validation() {
        assert!(validate_record(&record(OffsetDateTime::now_utc())).is_ok());
    }

    #[test]
    fn record_without_provenance_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let mut item = record(now);
        item.provenance = "  ".to_owned();
        assert!(validate_record(&item).is_err());
    }

    #[test]
    fn expiry_before_creation_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let mut item = record(now);
        item.expires_at = Some(now - Duration::days(1));
        assert!(validate_record(&item).is_err());
    }
}
