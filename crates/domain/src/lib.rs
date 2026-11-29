//! Pure SADA domain models.
//!
//! This crate has no HTTP, database, Discord, or runtime dependencies. Every
//! rule here is deterministic so a policy version can be replayed against
//! stored evidence.
//!
//! Layout:
//!
//! * [`values`] — identifiers, severity/confidence bands, scopes, status enums.
//! * [`models`] — entities and aggregate roots.
//! * [`errors`] — the domain and repository error contracts.

pub mod errors;
pub mod models;
pub mod values;

pub use errors::{DomainError, RepositoryError};
pub use models::{
    effective_intelligence_status, ActorType, AdminActionKind, AdminActionPayload, AuditEvent,
    EventPayload, EventType, EvidenceMetadata, IdentityStatus, Incident, IncidentStatus,
    IndicatorType, IntelligenceRecord, IntelligenceStatus, JoinBurstPayload, MassMentionPayload,
    NotificationStatus, RiskAssessment, RiskFactor, SecurityEvent, SecurityNotification,
    ServiceIdentity, Tenant, TenantPolicy,
};
pub use values::{
    AssessmentId, AuditId, Confidence, EventId, EvidenceId, EvidenceStatus, GuildId, IncidentId,
    InstallationId, IntelligenceId, NotificationId, Scope, Severity, TenantId, UserId,
};
