//! Small builders used across unit, integration, and HTTP tests.

use sada_domain::{
    EventId, EventType, GuildId, IdentityStatus, Scope, ServiceIdentity, TenantId, TenantPolicy,
    UserId,
};
use sada_events::EventEnvelope;
use sada_security::{generate_key_material, hash_secret, sign_request};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Build an active installation identity with a known plaintext secret.
#[must_use]
pub fn identity(tenant_id: TenantId, scopes: Vec<Scope>) -> (ServiceIdentity, String) {
    let (key_id, secret) = generate_key_material();
    let item = ServiceIdentity {
        identity_id: Uuid::new_v4(),
        tenant_id,
        name: "test-installation".to_owned(),
        key_id,
        secret_hash: hash_secret(&secret),
        scopes,
        status: IdentityStatus::Active,
        created_at: OffsetDateTime::now_utc(),
        last_used_at: None,
        revoked_at: None,
    };
    (item, secret)
}

/// Conservative policy with low thresholds so tests produce a real incident.
#[must_use]
pub fn policy(tenant_id: TenantId, now: OffsetDateTime) -> TenantPolicy {
    TenantPolicy {
        tenant_id,
        version: "policy-test".to_owned(),
        mass_mention_threshold: 3,
        mass_mention_window_seconds: 60,
        join_burst_threshold: 5,
        join_burst_window_seconds: 60,
        admin_action_threshold: 2,
        admin_action_window_seconds: 60,
        incident_score_threshold: 60,
        alert_score_threshold: 75,
        updated_at: now,
    }
}

/// A valid mass-mention envelope. Tests may mutate fields before sending it.
#[must_use]
pub fn ingest_envelope(tenant_id: TenantId, now: OffsetDateTime) -> EventEnvelope {
    let _ = tenant_id;
    EventEnvelope {
        schema_version: "1.0".to_owned(),
        event_id: EventId::new(),
        event_type: EventType::MassMention,
        source_guild_id: GuildId(123_456_789_012_345_678),
        occurred_at: now - Duration::seconds(2),
        observed_at: now,
        consent_version: "consent-1".to_owned(),
        source_component: "zyrix-adapter".to_owned(),
        subject_user_id: Some(UserId(987_654_321_012_345_678)),
        actor_user_id: None,
        payload: serde_json::json!({
            "message_count": 12,
            "mention_count": 40,
            "unique_channel_count": 6,
            "window_seconds": 30
        }),
        idempotency_key: format!("test-{}", Uuid::new_v4()),
        evidence_status: sada_domain::EvidenceStatus::Verified,
        verification_method: "fixture".to_owned(),
    }
}

/// Produce the four headers required by the HMAC signature scheme.
#[must_use]
pub fn signed_headers(
    secret: &str,
    key_id: &str,
    method: &str,
    path: &str,
    body: &[u8],
    timestamp: i64,
) -> Vec<(&'static str, String)> {
    let signature = sign_request(secret, method, path, timestamp, body).expect("valid secret");
    vec![
        ("x-sada-key-id", key_id.to_owned()),
        ("x-sada-timestamp", timestamp.to_string()),
        ("x-sada-signature", signature),
    ]
}
