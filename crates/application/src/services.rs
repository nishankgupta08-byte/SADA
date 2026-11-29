//! Smaller use cases around the ingest workflow.

use sada_domain::{
    AuditEvent, DomainError, EvidenceMetadata, Incident, IncidentStatus, IntelligenceRecord,
    NotificationId, SecurityNotification, TenantId, TenantPolicy,
};
use sada_evidence::validate as validate_evidence;
use sada_incidents::transition;
use sada_intelligence::validate_record;
use sada_policy::{validate_change, PolicyChange};
use time::OffsetDateTime;

use crate::{error::AppError, interfaces::StoreHandle};

pub async fn list_incidents(
    store: StoreHandle,
    tenant_id: TenantId,
    status: Option<IncidentStatus>,
    limit: i64,
) -> Result<Vec<Incident>, AppError> {
    bounded_limit(limit)?;
    Ok(store
        .incidents(tenant_id, status, limit.clamp(1, 200))
        .await?)
}

pub async fn transition_incident(
    store: StoreHandle,
    tenant_id: TenantId,
    incident_id: sada_domain::IncidentId,
    status: IncidentStatus,
    reason: &str,
    now: OffsetDateTime,
) -> Result<Incident, AppError> {
    let current = store
        .incident(tenant_id, incident_id)
        .await?
        .ok_or(AppError::Domain(DomainError::NotFound))?;
    transition(&current, status, reason, now)?;
    store
        .transition_incident(tenant_id, incident_id, status, reason, now)
        .await?
        .ok_or(AppError::Domain(DomainError::NotFound))
}

pub async fn list_notifications(
    store: StoreHandle,
    tenant_id: TenantId,
    limit: i64,
) -> Result<Vec<SecurityNotification>, AppError> {
    bounded_limit(limit)?;
    Ok(store.notifications(tenant_id, limit.clamp(1, 200)).await?)
}

pub async fn acknowledge_notification(
    store: StoreHandle,
    tenant_id: TenantId,
    notification_id: NotificationId,
    now: OffsetDateTime,
) -> Result<SecurityNotification, AppError> {
    store
        .acknowledge_notification(tenant_id, notification_id, now)
        .await?
        .ok_or(AppError::Domain(DomainError::NotFound))
}

pub async fn list_audit(
    store: StoreHandle,
    tenant_id: TenantId,
    limit: i64,
) -> Result<Vec<AuditEvent>, AppError> {
    bounded_limit(limit)?;
    Ok(store.audit_events(tenant_id, limit.clamp(1, 500)).await?)
}

pub async fn list_intelligence(
    store: StoreHandle,
    tenant_id: TenantId,
    limit: i64,
) -> Result<Vec<IntelligenceRecord>, AppError> {
    bounded_limit(limit)?;
    Ok(store.intelligence(tenant_id, limit.clamp(1, 200)).await?)
}

pub async fn store_intelligence(
    store: StoreHandle,
    record: &IntelligenceRecord,
) -> Result<(), AppError> {
    validate_record(record)?;
    Ok(store.insert_intelligence(record).await?)
}

pub async fn revoke_intelligence(
    store: StoreHandle,
    tenant_id: TenantId,
    intelligence_id: sada_domain::IntelligenceId,
    reason: &str,
    now: OffsetDateTime,
) -> Result<IntelligenceRecord, AppError> {
    if reason.trim().len() < 8 {
        return Err(DomainError::Policy(
            "revocation requires a rationale of at least 8 characters".to_owned(),
        )
        .into());
    }
    store
        .revoke_intelligence(tenant_id, intelligence_id, reason, now)
        .await?
        .ok_or(AppError::Domain(DomainError::NotFound))
}

pub async fn register_evidence(
    store: StoreHandle,
    metadata: &EvidenceMetadata,
) -> Result<(), AppError> {
    validate_evidence(metadata)?;
    Ok(store.insert_evidence(metadata).await?)
}

pub async fn update_policy(
    store: StoreHandle,
    tenant_id: TenantId,
    change: PolicyChange,
    now: OffsetDateTime,
) -> Result<TenantPolicy, AppError> {
    if tenant_id != change.next.tenant_id {
        return Err(
            DomainError::Unauthorized("cannot change another tenant's policy".to_owned()).into(),
        );
    }
    let current = store
        .policy(tenant_id, now)
        .await?
        .ok_or(AppError::Domain(DomainError::NotFound))?;
    let next = validate_change(&current, &change, now)?;
    store
        .put_policy(&next, &change.expected_version, change.reason.trim(), now)
        .await
        .map_err(AppError::from)
}

fn bounded_limit(limit: i64) -> Result<(), AppError> {
    if !(1..=500).contains(&limit) {
        return Err(DomainError::Validation("limit must be between 1 and 500".to_owned()).into());
    }
    Ok(())
}
