//! Ports and data contracts at the application boundary.
//!
//! The HTTP layer and the database layer both depend on these traits, never on
//! each other. `Store::commit` is the single transactional boundary for event
//! ingestion: event, assessment, incident, audit records, and notification are
//! accepted together or not at all.

use std::sync::Arc;

use async_trait::async_trait;
use sada_domain::{
    AuditEvent, EvidenceMetadata, Incident, IncidentStatus, IntelligenceRecord, RepositoryError,
    SecurityEvent, SecurityNotification, ServiceIdentity, TenantId, TenantPolicy,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Injectable time source. Production uses [`SystemClock`]; tests use a fixed
/// instant so deterministic replays are possible.
#[async_trait]
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Everything produced by one accepted event, handed to the store as a unit.
/// Audit records arrive unsealed; the store seals them inside the same
/// transaction so the chain cannot be interleaved by a concurrent writer.
#[derive(Debug, Clone)]
pub struct IngestCommit {
    pub event: SecurityEvent,
    pub assessment: Option<sada_domain::RiskAssessment>,
    pub incident_created: Option<Incident>,
    pub incident_updated: Option<Incident>,
    pub notification: Option<SecurityNotification>,
    pub audit: Vec<AuditEvent>,
}

/// Which pieces were actually persisted. Returned to the caller and stored on
/// the event so a replay can report the original result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitOutcome {
    pub assessment_created: bool,
    pub incident_created: bool,
    pub incident_updated: bool,
    pub notification_created: bool,
}

/// Public result of an ingest request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestResult {
    pub event_id: sada_domain::EventId,
    pub duplicate: bool,
    pub score: Option<u8>,
    pub severity: Option<sada_domain::Severity>,
    pub explanation: Option<String>,
    pub incident_id: Option<sada_domain::IncidentId>,
    pub notification_id: Option<sada_domain::NotificationId>,
    pub outcome: CommitOutcome,
}

/// Persistence contract used by every application service.
#[async_trait]
pub trait Store: Send + Sync {
    async fn ping(&self) -> Result<(), RepositoryError>;

    async fn identity_by_key_id(
        &self,
        key_id: &str,
    ) -> Result<Option<ServiceIdentity>, RepositoryError>;

    async fn touch_identity(&self, id: Uuid, at: OffsetDateTime) -> Result<(), RepositoryError>;

    async fn policy(
        &self,
        tenant_id: TenantId,
        now: OffsetDateTime,
    ) -> Result<Option<TenantPolicy>, RepositoryError>;

    async fn put_policy(
        &self,
        policy: &TenantPolicy,
        expected_version: &str,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<TenantPolicy, RepositoryError>;

    async fn event_by_idempotency(
        &self,
        tenant_id: TenantId,
        idempotency_key: &str,
    ) -> Result<Option<(SecurityEvent, serde_json::Value)>, RepositoryError>;

    async fn active_incident(
        &self,
        tenant_id: TenantId,
        dedup_key: &str,
    ) -> Result<Option<Incident>, RepositoryError>;

    async fn incident(
        &self,
        tenant_id: TenantId,
        incident_id: sada_domain::IncidentId,
    ) -> Result<Option<Incident>, RepositoryError>;

    async fn incidents(
        &self,
        tenant_id: TenantId,
        status: Option<IncidentStatus>,
        limit: i64,
    ) -> Result<Vec<Incident>, RepositoryError>;

    async fn transition_incident(
        &self,
        tenant_id: TenantId,
        incident_id: sada_domain::IncidentId,
        status: IncidentStatus,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Incident>, RepositoryError>;

    async fn latest_audit_hash(&self, tenant_id: TenantId) -> Result<String, RepositoryError>;

    async fn audit_events(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<AuditEvent>, RepositoryError>;

    async fn notifications(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<SecurityNotification>, RepositoryError>;

    async fn acknowledge_notification(
        &self,
        tenant_id: TenantId,
        notification_id: sada_domain::NotificationId,
        now: OffsetDateTime,
    ) -> Result<Option<SecurityNotification>, RepositoryError>;

    async fn insert_intelligence(&self, record: &IntelligenceRecord)
        -> Result<(), RepositoryError>;

    async fn intelligence(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<IntelligenceRecord>, RepositoryError>;

    async fn revoke_intelligence(
        &self,
        tenant_id: TenantId,
        intelligence_id: sada_domain::IntelligenceId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Option<IntelligenceRecord>, RepositoryError>;

    async fn insert_evidence(&self, metadata: &EvidenceMetadata) -> Result<(), RepositoryError>;

    async fn evidence(
        &self,
        tenant_id: TenantId,
        evidence_id: sada_domain::EvidenceId,
        access_scope: &str,
    ) -> Result<Option<EvidenceMetadata>, RepositoryError>;

    async fn record_evidence_verification(
        &self,
        tenant_id: TenantId,
        evidence_id: sada_domain::EvidenceId,
        matched: bool,
        now: OffsetDateTime,
    ) -> Result<(), RepositoryError>;

    /// The only write path for ingest. Implementations must run it in one
    /// transaction, including audit chain sealing and advisory serialization.
    async fn commit(&self, commit: IngestCommit) -> Result<CommitOutcome, RepositoryError>;
}

/// Shared handle used by services and HTTP state.
pub type StoreHandle = Arc<dyn Store>;
