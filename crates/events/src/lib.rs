//! Event envelope validation, canonicalization, and promotion to a
//! [`SecurityEvent`].
//!
//! The envelope is the untrusted wire shape. Nothing in it is trusted until
//! [`build_event`] has checked schema version, field bounds, time plausibility,
//! payload shape, and idempotency key syntax.

use sada_domain::{
    DomainError, EventId, EventPayload, EventType, EvidenceStatus, GuildId, InstallationId,
    SecurityEvent, TenantId, UserId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

/// Only this major version is accepted. A new major version requires an
/// explicit contract revision, never a silent reinterpretation.
pub const SUPPORTED_SCHEMA_VERSION: &str = "1.0";

/// Maximum accepted clock skew into the future for `occurred_at`/`observed_at`.
pub const MAX_FUTURE_SKEW_MINUTES: i64 = 5;

/// Maximum tolerated gap where `observed_at` precedes `occurred_at`.
pub const MAX_OBSERVED_LAG_HOURS: i64 = 1;

/// Untrusted event envelope as submitted by an installation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    pub schema_version: String,
    pub event_id: EventId,
    pub event_type: EventType,
    pub source_guild_id: GuildId,
    pub occurred_at: OffsetDateTime,
    pub observed_at: OffsetDateTime,
    pub consent_version: String,
    pub source_component: String,
    #[serde(default)]
    pub subject_user_id: Option<UserId>,
    #[serde(default)]
    pub actor_user_id: Option<UserId>,
    pub payload: serde_json::Value,
    pub idempotency_key: String,
    #[serde(default)]
    pub evidence_status: EvidenceStatus,
    pub verification_method: String,
}

impl EventEnvelope {
    /// Reject any unsupported major schema version before touching payloads.
    pub fn check_schema_version(&self) -> Result<(), DomainError> {
        if self.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(DomainError::Validation(format!(
                "unsupported schema_version {}; expected {SUPPORTED_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        Ok(())
    }

    /// SHA-256 over a canonical re-serialization of the envelope.
    ///
    /// The digest is used to distinguish "same idempotency key, same request"
    /// (safe replay) from "same key, different request" (conflict). Because it
    /// hashes the parsed structure rather than the raw bytes, insignificant
    /// JSON whitespace and key order cannot forge a conflict.
    pub fn canonical_hash(&self) -> Result<String, DomainError> {
        let canonical = CanonicalEnvelope {
            schema_version: &self.schema_version,
            event_id: self.event_id,
            event_type: self.event_type,
            source_guild_id: self.source_guild_id,
            occurred_at: self.occurred_at,
            observed_at: self.observed_at,
            consent_version: &self.consent_version,
            source_component: &self.source_component,
            subject_user_id: self.subject_user_id,
            actor_user_id: self.actor_user_id,
            payload: &self.payload,
            idempotency_key: &self.idempotency_key,
            evidence_status: self.evidence_status,
            verification_method: &self.verification_method,
        };
        let bytes = serde_json::to_vec(&canonical)
            .map_err(|error| DomainError::Validation(format!("cannot canonicalize: {error}")))?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }
}

/// Field-ordered projection used only for hashing. Never serialized to a client.
#[derive(Serialize)]
struct CanonicalEnvelope<'a> {
    schema_version: &'a str,
    event_id: EventId,
    event_type: EventType,
    source_guild_id: GuildId,
    occurred_at: OffsetDateTime,
    observed_at: OffsetDateTime,
    consent_version: &'a str,
    source_component: &'a str,
    subject_user_id: Option<UserId>,
    actor_user_id: Option<UserId>,
    payload: &'a serde_json::Value,
    idempotency_key: &'a str,
    evidence_status: EvidenceStatus,
    verification_method: &'a str,
}

/// Promote a validated envelope into a domain event.
///
/// Tenant and installation identity are supplied by the authenticated
/// principal, never by the request body.
pub fn build_event(
    envelope: EventEnvelope,
    tenant_id: TenantId,
    installation_id: InstallationId,
    received_at: OffsetDateTime,
) -> Result<SecurityEvent, DomainError> {
    envelope.check_schema_version()?;
    check_time_plausibility(&envelope, received_at)?;

    let body_hash = envelope.canonical_hash()?;
    let payload = EventPayload::from_value(envelope.event_type, envelope.payload)?;

    let event = SecurityEvent {
        event_id: envelope.event_id,
        tenant_id,
        installation_id,
        guild_id: envelope.source_guild_id,
        event_type: envelope.event_type,
        occurred_at: envelope.occurred_at,
        observed_at: envelope.observed_at,
        received_at,
        subject_user_id: envelope.subject_user_id,
        actor_user_id: envelope.actor_user_id,
        payload,
        source_component: envelope.source_component,
        consent_version: envelope.consent_version,
        idempotency_key: envelope.idempotency_key,
        body_hash,
        evidence_status: envelope.evidence_status,
        verification_method: envelope.verification_method,
    };
    event.validate()?;
    Ok(event)
}

fn check_time_plausibility(
    envelope: &EventEnvelope,
    received_at: OffsetDateTime,
) -> Result<(), DomainError> {
    let horizon = received_at + Duration::minutes(MAX_FUTURE_SKEW_MINUTES);
    if envelope.occurred_at > horizon {
        return Err(DomainError::Validation(
            "occurred_at is too far in the future".to_owned(),
        ));
    }
    if envelope.observed_at > horizon {
        return Err(DomainError::Validation(
            "observed_at is too far in the future".to_owned(),
        ));
    }
    if envelope.observed_at < envelope.occurred_at - Duration::hours(MAX_OBSERVED_LAG_HOURS) {
        return Err(DomainError::Validation(format!(
            "observed_at precedes occurred_at by more than {MAX_OBSERVED_LAG_HOURS} hour"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sada_domain::EventType;

    fn envelope() -> EventEnvelope {
        let now = OffsetDateTime::now_utc();
        EventEnvelope {
            schema_version: SUPPORTED_SCHEMA_VERSION.to_owned(),
            event_id: EventId::new(),
            event_type: EventType::MassMention,
            source_guild_id: GuildId(1234),
            occurred_at: now,
            observed_at: now,
            consent_version: "consent-1".to_owned(),
            source_component: "zyrix.mass_mention".to_owned(),
            subject_user_id: Some(UserId(99)),
            actor_user_id: None,
            payload: serde_json::json!({
                "message_count": 12,
                "mention_count": 40,
                "unique_channel_count": 3,
                "window_seconds": 30
            }),
            idempotency_key: "inst-0001".to_owned(),
            evidence_status: EvidenceStatus::Verified,
            verification_method: "discord-gateway".to_owned(),
        }
    }

    #[test]
    fn builds_a_valid_event() {
        let event = build_event(
            envelope(),
            TenantId::new(),
            InstallationId::new(),
            OffsetDateTime::now_utc(),
        )
        .expect("valid envelope");
        assert_eq!(event.event_type, EventType::MassMention);
        assert_eq!(event.body_hash.len(), 64);
    }

    #[test]
    fn unsupported_major_version_is_rejected() {
        let mut item = envelope();
        item.schema_version = "2.0".to_owned();
        assert!(item.check_schema_version().is_err());
    }

    #[test]
    fn payload_must_match_event_type() {
        let mut item = envelope();
        item.event_type = EventType::JoinBurst;
        let error = build_event(
            item,
            TenantId::new(),
            InstallationId::new(),
            OffsetDateTime::now_utc(),
        )
        .expect_err("mismatched payload");
        assert!(matches!(error, DomainError::Validation(_)));
    }

    #[test]
    fn hash_ignores_json_key_order_and_whitespace() {
        let first = envelope();
        let mut second = first.clone();
        second.payload = serde_json::json!({
            "window_seconds": 30,
            "unique_channel_count": 3,
            "mention_count": 40,
            "message_count": 12
        });
        assert_eq!(
            first.canonical_hash().unwrap(),
            second.canonical_hash().unwrap()
        );
    }

    #[test]
    fn hash_changes_when_content_changes() {
        let first = envelope();
        let mut second = first.clone();
        second.idempotency_key = "inst-0002".to_owned();
        assert_ne!(
            first.canonical_hash().unwrap(),
            second.canonical_hash().unwrap()
        );
    }

    #[test]
    fn future_events_are_rejected() {
        let mut item = envelope();
        item.occurred_at = OffsetDateTime::now_utc() + Duration::minutes(30);
        assert!(build_event(
            item,
            TenantId::new(),
            InstallationId::new(),
            OffsetDateTime::now_utc()
        )
        .is_err());
    }
}
