//! Tamper-evident audit chaining.
//!
//! Each record hashes its own canonical fields together with the previous
//! record's hash. Editing or removing a record breaks the chain from that point
//! onward. This is *detection*, not prevention: an attacker with write access
//! to the whole table can rebuild the chain, which is why the database role used
//! by the application must not be able to delete audit rows and why backups are
//! verified independently.
//!
//! The chain is per tenant so one tenant's volume cannot block another's writes.

use sada_domain::{AuditEvent, DomainError};
use sha2::{Digest, Sha256};

/// Genesis link value for a tenant's first record.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Compute the record hash over the immutable fields plus the previous hash.
///
/// `metadata` is included, so a silent change to stored context is also
/// detectable. Field order is fixed here and must not be reordered without a
/// chain version bump.
#[must_use]
pub fn record_hash(event: &AuditEvent) -> String {
    let mut hasher = Sha256::new();
    hasher.update(event.audit_id.0.as_bytes());
    hasher.update(event.tenant_id.0.as_bytes());
    hasher.update(event.actor_type.as_str().as_bytes());
    hasher.update(event.actor_id.as_bytes());
    hasher.update(event.action.as_bytes());
    hasher.update(event.object_type.as_bytes());
    hasher.update(event.object_id.as_bytes());
    hasher.update(event.outcome.as_bytes());
    hasher.update(event.request_id.as_bytes());
    hasher.update((event.occurred_at.unix_timestamp_nanos() / 1_000).to_be_bytes());
    hasher.update(event.prev_hash.as_bytes());
    hasher.update(event.metadata.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

/// Fill in the chain fields for a new record.
pub fn seal(event: &mut AuditEvent, prev_hash: &str) -> Result<(), DomainError> {
    if prev_hash.len() != 64 || !prev_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DomainError::Validation(
            "previous audit hash must be a 64-character hex digest".to_owned(),
        ));
    }
    event.prev_hash = prev_hash.to_ascii_lowercase();
    event.record_hash = record_hash(event);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// A record's stored hash does not match its contents.
    Tampered { audit_id: String },
    /// A record does not link to the hash before it.
    BrokenLink { audit_id: String },
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tampered { audit_id } => {
                write!(formatter, "audit record {audit_id} does not match its hash")
            }
            Self::BrokenLink { audit_id } => {
                write!(
                    formatter,
                    "audit record {audit_id} does not link to its predecessor"
                )
            }
        }
    }
}

impl std::error::Error for ChainError {}

/// Verify a tenant's records in append order.
pub fn verify_chain(records: &[AuditEvent]) -> Result<(), ChainError> {
    let mut expected_prev = GENESIS_HASH.to_owned();
    for record in records {
        if record.prev_hash != expected_prev {
            return Err(ChainError::BrokenLink {
                audit_id: record.audit_id.to_string(),
            });
        }
        if record_hash(record) != record.record_hash {
            return Err(ChainError::Tampered {
                audit_id: record.audit_id.to_string(),
            });
        }
        expected_prev = record.record_hash.clone();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sada_domain::{ActorType, AuditId, TenantId};
    use time::OffsetDateTime;

    fn event(tenant: TenantId, action: &str) -> AuditEvent {
        AuditEvent {
            audit_id: AuditId::new(),
            tenant_id: tenant,
            actor_type: ActorType::ServiceIdentity,
            actor_id: "identity:abc".to_owned(),
            action: action.to_owned(),
            object_type: "event".to_owned(),
            object_id: "evt-1".to_owned(),
            outcome: "accepted".to_owned(),
            request_id: "req-1".to_owned(),
            occurred_at: OffsetDateTime::now_utc(),
            prev_hash: String::new(),
            record_hash: String::new(),
            metadata: serde_json::json!({"score": 72}),
        }
    }

    fn sealed_chain(count: usize) -> Vec<AuditEvent> {
        let tenant = TenantId::new();
        let mut chain = Vec::new();
        let mut prev = GENESIS_HASH.to_owned();
        for index in 0..count {
            let mut record = event(tenant, &format!("action.{index}"));
            seal(&mut record, &prev).expect("seals");
            prev = record.record_hash.clone();
            chain.push(record);
        }
        chain
    }

    #[test]
    fn a_sealed_chain_verifies() {
        assert!(verify_chain(&sealed_chain(3)).is_ok());
    }

    #[test]
    fn empty_chain_verifies() {
        assert!(verify_chain(&[]).is_ok());
    }

    #[test]
    fn editing_a_record_breaks_its_hash() {
        let mut chain = sealed_chain(3);
        chain[1].outcome = "denied".to_owned();
        assert!(matches!(
            verify_chain(&chain),
            Err(ChainError::Tampered { .. })
        ));
    }

    #[test]
    fn removing_a_record_breaks_the_link() {
        let mut chain = sealed_chain(3);
        chain.remove(1);
        assert!(matches!(
            verify_chain(&chain),
            Err(ChainError::BrokenLink { .. })
        ));
    }

    #[test]
    fn reordering_records_breaks_the_link() {
        let mut chain = sealed_chain(3);
        chain.swap(0, 2);
        assert!(verify_chain(&chain).is_err());
    }

    #[test]
    fn seal_rejects_a_malformed_previous_hash() {
        let mut record = event(TenantId::new(), "x");
        assert!(seal(&mut record, "abc").is_err());
    }
}
