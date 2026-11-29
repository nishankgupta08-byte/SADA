//! In-memory implementation of the application persistence port.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use async_trait::async_trait;
use sada_application::interfaces::{CommitOutcome, IngestCommit, Store};
use sada_domain::{
    AuditEvent, EvidenceMetadata, Incident, IncidentId, IncidentStatus, IntelligenceId,
    IntelligenceRecord, NotificationId, RepositoryError, SecurityEvent, SecurityNotification,
    ServiceIdentity, TenantId, TenantPolicy,
};
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Debug, Clone)]
struct StoredEvent {
    event: SecurityEvent,
    result: serde_json::Value,
}

#[derive(Debug, Default)]
struct MemoryData {
    tenants: HashSet<Uuid>,
    identities: HashMap<String, ServiceIdentity>,
    policies: HashMap<Uuid, TenantPolicy>,
    events: HashMap<Uuid, StoredEvent>,
    idempotency: HashMap<(Uuid, String), Uuid>,
    assessments: usize,
    incidents: HashMap<Uuid, Incident>,
    audits: HashMap<Uuid, Vec<AuditEvent>>,
    notifications: HashMap<Uuid, Vec<SecurityNotification>>,
    intelligence: HashMap<Uuid, Vec<IntelligenceRecord>>,
    evidence: HashMap<Uuid, HashMap<Uuid, EvidenceMetadata>>,
    verifications: Vec<(Uuid, Uuid, bool, OffsetDateTime)>,
}

/// Observable counts for assertions outside the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemorySnapshot {
    pub tenants: usize,
    pub identities: usize,
    pub events: usize,
    pub assessments: usize,
    pub incidents: usize,
    pub audit_events: usize,
    pub notifications: usize,
    pub intelligence: usize,
    pub evidence: usize,
    pub verifications: usize,
}

/// Tenant-scoped in-memory store. `Clone` shares the same underlying data.
#[derive(Debug, Clone, Default)]
pub struct MemoryStore {
    data: std::sync::Arc<Mutex<MemoryData>>,
}

impl MemoryStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed_tenant(&self, tenant_id: TenantId) {
        let mut data = self.lock();
        data.tenants.insert(tenant_id.as_uuid());
    }

    pub fn seed_identity(&self, identity: ServiceIdentity) {
        let mut data = self.lock();
        data.tenants.insert(identity.tenant_id.as_uuid());
        data.identities.insert(identity.key_id.clone(), identity);
    }

    pub fn seed_policy(&self, policy: TenantPolicy) {
        let mut data = self.lock();
        data.tenants.insert(policy.tenant_id.as_uuid());
        data.policies.insert(policy.tenant_id.as_uuid(), policy);
    }

    #[must_use]
    pub fn snapshot(&self) -> MemorySnapshot {
        let data = self.lock();
        MemorySnapshot {
            tenants: data.tenants.len(),
            identities: data.identities.len(),
            events: data.events.len(),
            assessments: data.assessments,
            incidents: data.incidents.len(),
            audit_events: data.audits.values().map(Vec::len).sum(),
            notifications: data.notifications.values().map(Vec::len).sum(),
            intelligence: data.intelligence.values().map(Vec::len).sum(),
            evidence: data.evidence.values().map(HashMap::len).sum(),
            verifications: data.verifications.len(),
        }
    }

    #[must_use]
    pub fn audit_for(&self, tenant_id: TenantId) -> Vec<AuditEvent> {
        self.lock()
            .audits
            .get(&tenant_id.as_uuid())
            .cloned()
            .unwrap_or_default()
    }

    #[must_use]
    pub fn incident(&self, tenant_id: TenantId, incident_id: IncidentId) -> Option<Incident> {
        let data = self.lock();
        data.incidents
            .get(&incident_id.as_uuid())
            .filter(|item| item.tenant_id == tenant_id)
            .cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryData> {
        self.data.lock().expect("test store lock is not poisoned")
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn ping(&self) -> Result<(), RepositoryError> {
        Ok(())
    }

    async fn identity_by_key_id(
        &self,
        key_id: &str,
    ) -> Result<Option<ServiceIdentity>, RepositoryError> {
        Ok(self
            .lock()
            .identities
            .get(key_id)
            .filter(|item| item.status.is_active())
            .cloned())
    }

    async fn touch_identity(&self, id: Uuid, at: OffsetDateTime) -> Result<(), RepositoryError> {
        let mut data = self.lock();
        if let Some(identity) = data
            .identities
            .values_mut()
            .find(|item| item.identity_id == id)
        {
            identity.last_used_at = Some(at);
        }
        Ok(())
    }

    async fn policy(
        &self,
        tenant_id: TenantId,
        _now: OffsetDateTime,
    ) -> Result<Option<TenantPolicy>, RepositoryError> {
        Ok(self.lock().policies.get(&tenant_id.as_uuid()).cloned())
    }

    async fn put_policy(
        &self,
        policy: &TenantPolicy,
        expected_version: &str,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<TenantPolicy, RepositoryError> {
        let mut data = self.lock();
        let current = data
            .policies
            .get(&policy.tenant_id.as_uuid())
            .cloned()
            .ok_or(RepositoryError::NotFound)?;
        if current.version != expected_version {
            return Err(RepositoryError::Conflict(
                "policy revision changed".to_owned(),
            ));
        }
        data.policies
            .insert(policy.tenant_id.as_uuid(), policy.clone());
        let mut record = AuditEvent {
            audit_id: sada_domain::AuditId::new(),
            tenant_id: policy.tenant_id,
            actor_type: sada_domain::ActorType::Operator,
            actor_id: "policy-change".to_owned(),
            action: "policy.updated".to_owned(),
            object_type: "policy".to_owned(),
            object_id: policy.tenant_id.to_string(),
            outcome: "updated".to_owned(),
            request_id: "policy-change".to_owned(),
            occurred_at: now,
            prev_hash: String::new(),
            record_hash: String::new(),
            metadata: serde_json::json!({"reason": reason, "version": policy.version}),
        };
        let previous = data
            .audits
            .get(&policy.tenant_id.as_uuid())
            .and_then(|records| records.last())
            .map(|record| record.record_hash.clone())
            .unwrap_or_else(|| sada_audit::GENESIS_HASH.to_owned());
        sada_audit::seal(&mut record, &previous).map_err(|_| RepositoryError::Integrity)?;
        data.audits
            .entry(policy.tenant_id.as_uuid())
            .or_default()
            .push(record);
        Ok(policy.clone())
    }

    async fn event_by_idempotency(
        &self,
        tenant_id: TenantId,
        idempotency_key: &str,
    ) -> Result<Option<(SecurityEvent, serde_json::Value)>, RepositoryError> {
        let data = self.lock();
        let id = data
            .idempotency
            .get(&(tenant_id.as_uuid(), idempotency_key.to_owned()))
            .copied();
        Ok(id
            .and_then(|id| data.events.get(&id))
            .map(|stored| (stored.event.clone(), stored.result.clone())))
    }

    async fn active_incident(
        &self,
        tenant_id: TenantId,
        dedup_key: &str,
    ) -> Result<Option<Incident>, RepositoryError> {
        Ok(self
            .lock()
            .incidents
            .values()
            .find(|item| {
                item.tenant_id == tenant_id
                    && item.dedup_key == dedup_key
                    && item.status.is_active()
            })
            .cloned())
    }

    async fn incident(
        &self,
        tenant_id: TenantId,
        incident_id: IncidentId,
    ) -> Result<Option<Incident>, RepositoryError> {
        Ok(self
            .lock()
            .incidents
            .get(&incident_id.as_uuid())
            .filter(|item| item.tenant_id == tenant_id)
            .cloned())
    }

    async fn incidents(
        &self,
        tenant_id: TenantId,
        status: Option<IncidentStatus>,
        limit: i64,
    ) -> Result<Vec<Incident>, RepositoryError> {
        let mut rows: Vec<Incident> = self
            .lock()
            .incidents
            .values()
            .filter(|item| {
                item.tenant_id == tenant_id && status.is_none_or(|value| item.status == value)
            })
            .cloned()
            .collect();
        rows.sort_by_key(|left| std::cmp::Reverse(left.updated_at));
        rows.truncate(limit.max(0) as usize);
        Ok(rows)
    }

    async fn transition_incident(
        &self,
        tenant_id: TenantId,
        incident_id: IncidentId,
        status: IncidentStatus,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Incident>, RepositoryError> {
        let mut data = self.lock();
        let Some(current) = data.incidents.get(&incident_id.as_uuid()).cloned() else {
            return Ok(None);
        };
        if current.tenant_id != tenant_id {
            return Ok(None);
        }
        let _ = reason;
        if !sada_incidents::is_allowed_transition(current.status, status) {
            return Err(RepositoryError::Conflict("illegal transition".to_owned()));
        }
        let next = Incident {
            status,
            updated_at: now,
            ..current
        };
        data.incidents.insert(incident_id.as_uuid(), next.clone());
        Ok(Some(next))
    }

    async fn latest_audit_hash(&self, tenant_id: TenantId) -> Result<String, RepositoryError> {
        Ok(self
            .lock()
            .audits
            .get(&tenant_id.as_uuid())
            .and_then(|records| records.last())
            .map(|record| record.record_hash.clone())
            .unwrap_or_else(|| sada_audit::GENESIS_HASH.to_owned()))
    }

    async fn audit_events(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<AuditEvent>, RepositoryError> {
        let mut records = self
            .lock()
            .audits
            .get(&tenant_id.as_uuid())
            .cloned()
            .unwrap_or_default();
        // Match PgStore: newest append first. Tied timestamps must not reorder
        // the chain, so reverse insertion order rather than sorting by time.
        records.reverse();
        records.truncate(limit.max(0) as usize);
        Ok(records)
    }

    async fn notifications(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<SecurityNotification>, RepositoryError> {
        let mut rows = self
            .lock()
            .notifications
            .get(&tenant_id.as_uuid())
            .cloned()
            .unwrap_or_default();
        rows.sort_by_key(|left| std::cmp::Reverse(left.created_at));
        rows.truncate(limit.max(0) as usize);
        Ok(rows)
    }

    async fn acknowledge_notification(
        &self,
        tenant_id: TenantId,
        notification_id: NotificationId,
        now: OffsetDateTime,
    ) -> Result<Option<SecurityNotification>, RepositoryError> {
        let mut data = self.lock();
        let Some(rows) = data.notifications.get_mut(&tenant_id.as_uuid()) else {
            return Ok(None);
        };
        let Some(item) = rows
            .iter_mut()
            .find(|item| item.notification_id == notification_id && item.status.is_pending())
        else {
            return Ok(None);
        };
        item.status = sada_domain::NotificationStatus::Acknowledged;
        item.acknowledged_at = Some(now);
        Ok(Some(item.clone()))
    }

    async fn insert_intelligence(
        &self,
        record: &IntelligenceRecord,
    ) -> Result<(), RepositoryError> {
        let mut data = self.lock();
        let rows = data
            .intelligence
            .entry(record.tenant_id.as_uuid())
            .or_default();
        if rows.iter().any(|item| {
            item.indicator_hash == record.indicator_hash && item.provenance == record.provenance
        }) {
            return Ok(());
        }
        rows.push(record.clone());
        Ok(())
    }

    async fn intelligence(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<IntelligenceRecord>, RepositoryError> {
        let mut rows = self
            .lock()
            .intelligence
            .get(&tenant_id.as_uuid())
            .cloned()
            .unwrap_or_default();
        rows.sort_by_key(|left| std::cmp::Reverse(left.created_at));
        rows.truncate(limit.max(0) as usize);
        Ok(rows)
    }

    async fn revoke_intelligence(
        &self,
        tenant_id: TenantId,
        intelligence_id: IntelligenceId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Option<IntelligenceRecord>, RepositoryError> {
        let mut data = self.lock();
        let Some(rows) = data.intelligence.get_mut(&tenant_id.as_uuid()) else {
            return Ok(None);
        };
        let Some(item) = rows
            .iter_mut()
            .find(|item| item.intelligence_id == intelligence_id && item.status.is_active())
        else {
            return Ok(None);
        };
        let _ = reason;
        item.status = sada_domain::IntelligenceStatus::Revoked;
        item.revoked_at = Some(now);
        Ok(Some(item.clone()))
    }

    async fn insert_evidence(&self, metadata: &EvidenceMetadata) -> Result<(), RepositoryError> {
        let mut data = self.lock();
        let rows = data
            .evidence
            .entry(metadata.tenant_id.as_uuid())
            .or_default();
        if rows.contains_key(&metadata.evidence_id.as_uuid()) {
            return Err(RepositoryError::Conflict(
                "evidence already registered".to_owned(),
            ));
        }
        rows.insert(metadata.evidence_id.as_uuid(), metadata.clone());
        Ok(())
    }

    async fn evidence(
        &self,
        tenant_id: TenantId,
        evidence_id: sada_domain::EvidenceId,
        access_scope: &str,
    ) -> Result<Option<EvidenceMetadata>, RepositoryError> {
        Ok(self
            .lock()
            .evidence
            .get(&tenant_id.as_uuid())
            .and_then(|rows| rows.get(&evidence_id.as_uuid()))
            .filter(|item| item.access_scope == access_scope)
            .cloned())
    }

    async fn record_evidence_verification(
        &self,
        tenant_id: TenantId,
        evidence_id: sada_domain::EvidenceId,
        matched: bool,
        now: OffsetDateTime,
    ) -> Result<(), RepositoryError> {
        self.lock()
            .verifications
            .push((tenant_id.as_uuid(), evidence_id.as_uuid(), matched, now));
        Ok(())
    }

    async fn commit(&self, commit: IngestCommit) -> Result<CommitOutcome, RepositoryError> {
        let mut data = self.lock();
        let tenant = commit.event.tenant_id;
        if commit.audit.iter().any(|record| record.tenant_id != tenant) {
            return Err(RepositoryError::Integrity);
        }
        let key = (tenant.as_uuid(), commit.event.idempotency_key.clone());
        if data.idempotency.contains_key(&key) {
            return Err(RepositoryError::Conflict(
                "idempotency key claimed by concurrent ingest".to_owned(),
            ));
        }
        data.idempotency
            .insert(key, commit.event.event_id.as_uuid());

        let mut outcome = CommitOutcome {
            assessment_created: false,
            incident_created: false,
            incident_updated: false,
            notification_created: false,
        };
        if commit.assessment.is_some() {
            data.assessments += 1;
            outcome.assessment_created = true;
        }

        let incident_id = if let Some(incident) = &commit.incident_created {
            data.incidents
                .insert(incident.incident_id.as_uuid(), incident.clone());
            outcome.incident_created = true;
            Some(incident.incident_id)
        } else if let Some(incident) = &commit.incident_updated {
            let current = data
                .incidents
                .get(&incident.incident_id.as_uuid())
                .cloned()
                .ok_or(RepositoryError::NotFound)?;
            if current.updated_at != incident.updated_at && current != *incident {
                return Err(RepositoryError::Conflict(
                    "incident changed during ingest".to_owned(),
                ));
            }
            data.incidents
                .insert(incident.incident_id.as_uuid(), incident.clone());
            outcome.incident_updated = true;
            Some(incident.incident_id)
        } else {
            None
        };
        let mut previous = data
            .audits
            .get(&tenant.as_uuid())
            .and_then(|records| records.last())
            .map(|record| record.record_hash.clone())
            .unwrap_or_else(|| sada_audit::GENESIS_HASH.to_owned());
        for record in &commit.audit {
            let mut sealed = record.clone();
            sada_audit::seal(&mut sealed, &previous).map_err(|_| RepositoryError::Integrity)?;
            previous = sealed.record_hash.clone();
            data.audits
                .entry(tenant.as_uuid())
                .or_default()
                .push(sealed);
        }

        if let Some(notification) = &commit.notification {
            data.notifications
                .entry(tenant.as_uuid())
                .or_default()
                .push(notification.clone());
            outcome.notification_created = true;
        }

        let response = sada_application::IngestResult {
            event_id: commit.event.event_id,
            duplicate: false,
            score: commit.assessment.as_ref().map(|item| item.score),
            severity: commit.assessment.as_ref().map(|item| item.severity),
            explanation: commit
                .assessment
                .as_ref()
                .map(|item| item.explanation.clone()),
            incident_id,
            notification_id: commit
                .notification
                .as_ref()
                .map(|item| item.notification_id),
            outcome: outcome.clone(),
        };
        data.events.insert(
            commit.event.event_id.as_uuid(),
            StoredEvent {
                event: commit.event.clone(),
                result: serde_json::to_value(response).map_err(|_| RepositoryError::Integrity)?,
            },
        );
        Ok(outcome)
    }
}
