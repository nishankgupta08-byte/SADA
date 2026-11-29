//! Domain entities and aggregate roots.

pub mod assessment;
pub mod audit;
pub mod event;
pub mod evidence;
pub mod incident;
pub mod intelligence;
pub mod notification;
pub mod policy;
pub mod tenant;

pub use assessment::{RiskAssessment, RiskFactor};
pub use audit::{ActorType, AuditEvent};
pub use event::{
    AdminActionKind, AdminActionPayload, EventPayload, EventType, JoinBurstPayload,
    MassMentionPayload, SecurityEvent,
};
pub use evidence::EvidenceMetadata;
pub use incident::{Incident, IncidentStatus};
pub use intelligence::{
    effective_intelligence_status, IndicatorType, IntelligenceRecord, IntelligenceStatus,
};
pub use notification::{NotificationStatus, SecurityNotification};
pub use policy::TenantPolicy;
pub use tenant::{IdentityStatus, ServiceIdentity, Tenant};
