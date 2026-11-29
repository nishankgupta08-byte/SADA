//! Event ingestion workflow.
//!
//! This is the only path that turns an untrusted envelope into persisted
//! intelligence. Detection and scoring stay pure; every side effect is bundled
//! into one [`Store::commit`] call.

use std::sync::Arc;

use sada_audit::GENESIS_HASH;
use sada_detection::{DetectorRegistry, Finding};
use sada_domain::{
    ActorType, AuditEvent, AuditId, DomainError, Incident, InstallationId, NotificationId,
    SecurityEvent, SecurityNotification, ServiceIdentity, Severity,
};
use sada_events::{build_event, EventEnvelope};
use sada_incidents::{apply, open, Observation};
use sada_policy::resolve;
use sada_risk::assess;
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    error::AppError,
    interfaces::{Clock, IngestCommit, IngestResult, StoreHandle},
};

/// Bounded request id length; longer values are truncated rather than rejected.
const MAX_REQUEST_ID_LEN: usize = 128;

pub struct IngestService {
    store: StoreHandle,
    clock: Arc<dyn Clock>,
    detectors: DetectorRegistry,
}

impl IngestService {
    #[must_use]
    pub fn new(store: StoreHandle, clock: Arc<dyn Clock>) -> Self {
        Self {
            store,
            clock,
            detectors: DetectorRegistry::with_default_rules(),
        }
    }

    #[must_use]
    pub fn with_detectors(
        store: StoreHandle,
        clock: Arc<dyn Clock>,
        detectors: DetectorRegistry,
    ) -> Self {
        Self {
            store,
            clock,
            detectors,
        }
    }

    /// Validate, detect, score, correlate, and commit one event.
    pub async fn ingest(
        &self,
        identity: &ServiceIdentity,
        envelope: EventEnvelope,
        request_id: &str,
    ) -> Result<IngestResult, AppError> {
        let now = self.clock.now();
        let request_id = truncate(request_id);
        let installation_id = InstallationId::from(identity.identity_id);

        let event = build_event(envelope, identity.tenant_id, installation_id, now)?;

        if let Some((previous, stored_result)) = self
            .store
            .event_by_idempotency(identity.tenant_id, &event.idempotency_key)
            .await?
        {
            if previous.body_hash != event.body_hash {
                return Err(AppError::Domain(DomainError::Conflict(
                    "idempotency key reused with different content".to_owned(),
                )));
            }
            let mut result: IngestResult = serde_json::from_value(stored_result).map_err(|_| {
                AppError::Domain(DomainError::Conflict(
                    "stored ingest result is unreadable".to_owned(),
                ))
            })?;
            result.duplicate = true;
            return Ok(result);
        }

        let stored_policy = self.store.policy(identity.tenant_id, now).await?;
        let policy = resolve(identity.tenant_id, stored_policy, now)?;

        let findings = self.detectors.evaluate(&event, &policy);
        let assessment = assess(identity.tenant_id, event.event_id, &policy, &findings, now);

        let mut incident_created = None;
        let mut incident_updated = None;
        let mut notification = None;

        if let Some(assessment) = &assessment {
            if assessment.score >= policy.incident_score_threshold {
                let observation = observation_for(&event, &findings, assessment)?;
                let existing = self
                    .store
                    .active_incident(identity.tenant_id, &observation.dedup_key)
                    .await?;
                incident_created = match existing {
                    Some(current) => {
                        let next = apply(&current, &observation, now)?;
                        if next != current {
                            incident_updated = Some(next);
                        }
                        None
                    }
                    None => Some(open(
                        identity.tenant_id,
                        event.guild_id,
                        event.subject_user_id,
                        &observation,
                        now,
                    )?),
                };

                let should_notify = incident_created.is_some()
                    || assessment.score >= policy.alert_score_threshold
                    || incident_updated
                        .as_ref()
                        .is_some_and(|incident| incident.severity > Severity::Medium);
                if should_notify {
                    notification = Some(build_notification(
                        identity.tenant_id,
                        incident_created
                            .as_ref()
                            .or(incident_updated.as_ref())
                            .map(|incident| incident.incident_id)
                            .unwrap_or_else(|| sada_domain::IncidentId::from(Uuid::nil())),
                        assessment.score,
                        assessment.severity,
                        &assessment.explanation,
                        now,
                    )?);
                }
            }
        }

        let audit = build_audit_records(
            identity,
            &event,
            assessment.as_ref().map(|item| (item.score, item.severity)),
            incident_created.as_ref(),
            incident_updated.as_ref(),
            notification.as_ref(),
            &request_id,
            now,
        );

        let event_id = event.event_id;
        let commit = IngestCommit {
            event,
            assessment,
            incident_created,
            incident_updated,
            notification,
            audit,
        };

        let score = commit.assessment.as_ref().map(|item| item.score);
        let severity = commit.assessment.as_ref().map(|item| item.severity);
        let explanation = commit
            .assessment
            .as_ref()
            .map(|item| item.explanation.clone());
        let incident_id = commit
            .incident_created
            .as_ref()
            .or(commit.incident_updated.as_ref())
            .map(|item| item.incident_id);
        let notification_id = commit
            .notification
            .as_ref()
            .map(|item| item.notification_id);

        let outcome = match self.store.commit(commit).await {
            Ok(outcome) => outcome,
            Err(sada_domain::RepositoryError::Conflict(reason)) => {
                return Err(AppError::Conflict(reason));
            }
            Err(error) => return Err(AppError::Storage(error)),
        };

        Ok(IngestResult {
            event_id,
            duplicate: false,
            score,
            severity,
            explanation,
            incident_id,
            notification_id,
            outcome,
        })
    }
}

fn truncate(value: &str) -> String {
    if value.len() <= MAX_REQUEST_ID_LEN {
        value.to_owned()
    } else {
        value[..MAX_REQUEST_ID_LEN].to_owned()
    }
}

fn observation_for(
    event: &SecurityEvent,
    findings: &[Finding],
    assessment: &sada_domain::RiskAssessment,
) -> Result<Observation, DomainError> {
    let primary = findings
        .iter()
        .max_by_key(|finding| finding.severity)
        .ok_or_else(|| {
            DomainError::Validation("assessment exists without a matching rule".to_owned())
        })?;
    let title = format!("{} in guild {}", primary.rule.id, event.guild_id);
    let summary = assessment.explanation.clone();
    Ok(Observation {
        dedup_key: primary.dedup_key(event),
        severity: assessment.severity,
        score: assessment.score,
        rule_id: primary.rule.id.to_owned(),
        title,
        summary,
        assessment_id: assessment.assessment_id,
        observed_at: event.observed_at,
    })
}

fn build_notification(
    tenant_id: sada_domain::TenantId,
    incident_id: sada_domain::IncidentId,
    score: u8,
    severity: Severity,
    explanation: &str,
    now: OffsetDateTime,
) -> Result<SecurityNotification, DomainError> {
    let body = format!("Score {score}/100 ({severity}). {explanation}");
    if body.trim().is_empty() || body.len() > 2_000 {
        return Err(DomainError::Validation(
            "notification body must be non-empty and at most 2000 characters".to_owned(),
        ));
    }
    Ok(SecurityNotification {
        notification_id: NotificationId::new(),
        tenant_id,
        incident_id,
        status: sada_domain::NotificationStatus::Pending,
        title: format!("SADA review required: {severity}"),
        body,
        created_at: now,
        acknowledged_at: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_audit_records(
    identity: &ServiceIdentity,
    event: &SecurityEvent,
    assessment: Option<(u8, Severity)>,
    incident_created: Option<&Incident>,
    incident_updated: Option<&Incident>,
    notification: Option<&SecurityNotification>,
    request_id: &str,
    now: OffsetDateTime,
) -> Vec<AuditEvent> {
    let mut records = Vec::new();
    records.push(audit(
        identity,
        "event.ingested",
        "event",
        &event.event_id.to_string(),
        "accepted",
        request_id,
        json!({
            "event_type": event.event_type.as_str(),
            "guild_id": event.guild_id.to_string(),
            "evidence_status": event.evidence_status.as_str(),
        }),
        now,
    ));
    if let Some((score, severity)) = assessment {
        records.push(audit(
            identity,
            "assessment.created",
            "assessment",
            &event.event_id.to_string(),
            "created",
            request_id,
            json!({"score": score, "severity": severity.as_str()}),
            now,
        ));
    }
    if let Some(incident) = incident_created {
        records.push(audit(
            identity,
            "incident.created",
            "incident",
            &incident.incident_id.to_string(),
            "created",
            request_id,
            json!({"severity": incident.severity.as_str()}),
            now,
        ));
    }
    if let Some(incident) = incident_updated {
        records.push(audit(
            identity,
            "incident.updated",
            "incident",
            &incident.incident_id.to_string(),
            "updated",
            request_id,
            json!({"event_count": incident.event_count, "severity": incident.severity.as_str()}),
            now,
        ));
    }
    if let Some(notification) = notification {
        records.push(audit(
            identity,
            "notification.created",
            "notification",
            &notification.notification_id.to_string(),
            "created",
            request_id,
            json!({"incident_id": notification.incident_id.to_string()}),
            now,
        ));
    }
    records
}

fn audit(
    identity: &ServiceIdentity,
    action: &str,
    object_type: &str,
    object_id: &str,
    outcome: &str,
    request_id: &str,
    metadata: serde_json::Value,
    now: OffsetDateTime,
) -> AuditEvent {
    AuditEvent {
        audit_id: AuditId::new(),
        tenant_id: identity.tenant_id,
        actor_type: ActorType::ServiceIdentity,
        actor_id: identity.identity_id.to_string(),
        action: action.to_owned(),
        object_type: object_type.to_owned(),
        object_id: object_id.to_owned(),
        outcome: outcome.to_owned(),
        request_id: request_id.to_owned(),
        occurred_at: now,
        prev_hash: GENESIS_HASH.to_owned(),
        record_hash: String::new(),
        metadata,
    }
}
