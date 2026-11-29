//! Tenant-scoped repository implementations over PostgreSQL.

use async_trait::async_trait;
use sada_application::interfaces::{CommitOutcome, IngestCommit, Store};
use sada_domain::{
    ActorType, AuditEvent, Confidence, DomainError, EvidenceMetadata, EvidenceStatus, GuildId,
    IdentityStatus, Incident, IncidentId, IncidentStatus, IndicatorType, IntelligenceId,
    IntelligenceRecord, IntelligenceStatus, NotificationId, NotificationStatus, RepositoryError,
    Scope, SecurityEvent, SecurityNotification, ServiceIdentity, Severity, TenantId, TenantPolicy,
    UserId,
};
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::connection::PgStore;
use crate::transactions::commit_ingest;

#[derive(FromRow)]
struct ServiceIdentityRow {
    identity_id: Uuid,
    tenant_id: Uuid,
    name: String,
    key_id: String,
    secret_hash: String,
    scopes: Vec<String>,
    status: String,
    created_at: OffsetDateTime,
    last_used_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

#[derive(FromRow)]
struct PolicyRow {
    tenant_id: Uuid,
    version: String,
    mass_mention_threshold: i32,
    mass_mention_window_seconds: i32,
    join_burst_threshold: i32,
    join_burst_window_seconds: i32,
    admin_action_threshold: i32,
    admin_action_window_seconds: i32,
    incident_score_threshold: i16,
    alert_score_threshold: i16,
    updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct EventRow {
    event_id: Uuid,
    tenant_id: Uuid,
    installation_id: Uuid,
    guild_id: i64,
    event_type: String,
    occurred_at: OffsetDateTime,
    observed_at: OffsetDateTime,
    received_at: OffsetDateTime,
    subject_user_id: Option<i64>,
    actor_user_id: Option<i64>,
    payload: serde_json::Value,
    source_component: String,
    consent_version: String,
    idempotency_key: String,
    body_hash: String,
    evidence_status: String,
    verification_method: String,
    ingest_result: Option<serde_json::Value>,
}

#[derive(FromRow)]
struct IncidentRow {
    incident_id: Uuid,
    tenant_id: Uuid,
    guild_id: i64,
    subject_user_id: Option<i64>,
    status: String,
    severity: String,
    title: String,
    summary: String,
    dedup_key: String,
    risk_assessment_id: Uuid,
    event_count: i64,
    first_seen_at: OffsetDateTime,
    last_seen_at: OffsetDateTime,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

#[derive(FromRow)]
struct AuditRow {
    audit_id: Uuid,
    tenant_id: Uuid,
    actor_type: String,
    actor_id: String,
    action: String,
    object_type: String,
    object_id: String,
    outcome: String,
    request_id: String,
    occurred_at: OffsetDateTime,
    prev_hash: String,
    record_hash: String,
    metadata: serde_json::Value,
}

#[derive(FromRow)]
struct NotificationRow {
    notification_id: Uuid,
    tenant_id: Uuid,
    incident_id: Uuid,
    status: String,
    title: String,
    body: String,
    created_at: OffsetDateTime,
    acknowledged_at: Option<OffsetDateTime>,
}

#[derive(FromRow)]
struct IntelligenceRow {
    intelligence_id: Uuid,
    tenant_id: Uuid,
    indicator_type: String,
    indicator_hash: String,
    category: String,
    severity: String,
    confidence: String,
    source: String,
    provenance: String,
    status: String,
    first_seen_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
}

#[derive(FromRow)]
struct EvidenceRow {
    evidence_id: Uuid,
    tenant_id: Uuid,
    incident_id: Option<Uuid>,
    media_type: String,
    size_bytes: i64,
    sha256_hex: String,
    source_ref: String,
    access_scope: String,
    retention_until: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
}

#[async_trait]
impl Store for PgStore {
    async fn ping(&self) -> Result<(), RepositoryError> {
        sqlx::query("SELECT 1")
            .fetch_one(self.pool_ref())
            .await
            .map_err(|_| RepositoryError::Unavailable)?;
        Ok(())
    }

    async fn identity_by_key_id(
        &self,
        key_id: &str,
    ) -> Result<Option<ServiceIdentity>, RepositoryError> {
        let row: Option<ServiceIdentityRow> = sqlx::query_as(
            "SELECT identity_id, tenant_id, name, key_id, secret_hash, scopes, status,
                    created_at, last_used_at, revoked_at
             FROM service_identities WHERE key_id = $1 AND status = 'active'",
        )
        .bind(key_id)
        .fetch_optional(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        row.map(identity_from_row).transpose()
    }

    async fn touch_identity(&self, id: Uuid, at: OffsetDateTime) -> Result<(), RepositoryError> {
        sqlx::query("UPDATE service_identities SET last_used_at = $2 WHERE identity_id = $1")
            .bind(id)
            .bind(at)
            .execute(self.pool_ref())
            .await
            .map_err(|_| RepositoryError::Unavailable)?;
        Ok(())
    }

    async fn policy(
        &self,
        tenant_id: TenantId,
        _now: OffsetDateTime,
    ) -> Result<Option<TenantPolicy>, RepositoryError> {
        let row: Option<PolicyRow> =
            sqlx::query_as("SELECT * FROM tenant_policies WHERE tenant_id = $1")
                .bind(tenant_id.as_uuid())
                .fetch_optional(self.pool_ref())
                .await
                .map_err(|_| RepositoryError::Unavailable)?;
        row.map(|row| {
            Ok(TenantPolicy {
                tenant_id: TenantId::from(row.tenant_id),
                version: row.version,
                mass_mention_threshold: row.mass_mention_threshold as u32,
                mass_mention_window_seconds: row.mass_mention_window_seconds as u32,
                join_burst_threshold: row.join_burst_threshold as u32,
                join_burst_window_seconds: row.join_burst_window_seconds as u32,
                admin_action_threshold: row.admin_action_threshold as u32,
                admin_action_window_seconds: row.admin_action_window_seconds as u32,
                incident_score_threshold: row.incident_score_threshold as u8,
                alert_score_threshold: row.alert_score_threshold as u8,
                updated_at: row.updated_at,
            })
        })
        .transpose()
    }

    async fn put_policy(
        &self,
        policy: &TenantPolicy,
        expected_version: &str,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<TenantPolicy, RepositoryError> {
        let mut tx = self
            .pool()
            .begin()
            .await
            .map_err(|_| RepositoryError::Unavailable)?;
        let result = sqlx::query(
            "UPDATE tenant_policies SET version=$3, mass_mention_threshold=$4,
                mass_mention_window_seconds=$5, join_burst_threshold=$6,
                join_burst_window_seconds=$7, admin_action_threshold=$8,
                admin_action_window_seconds=$9, incident_score_threshold=$10,
                alert_score_threshold=$11, updated_at=$12
             WHERE tenant_id=$1 AND version=$2",
        )
        .bind(policy.tenant_id.as_uuid())
        .bind(expected_version)
        .bind(&policy.version)
        .bind(policy.mass_mention_threshold as i32)
        .bind(policy.mass_mention_window_seconds as i32)
        .bind(policy.join_burst_threshold as i32)
        .bind(policy.join_burst_window_seconds as i32)
        .bind(policy.admin_action_threshold as i32)
        .bind(policy.admin_action_window_seconds as i32)
        .bind(i16::from(policy.incident_score_threshold))
        .bind(i16::from(policy.alert_score_threshold))
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        if result.rows_affected() != 1 {
            return Err(RepositoryError::Conflict(
                "policy revision changed".to_owned(),
            ));
        }
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT record_hash FROM audit_events WHERE tenant_id=$1 ORDER BY sequence DESC LIMIT 1",
        )
        .bind(policy.tenant_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        let mut record = AuditEvent {
            audit_id: sada_domain::AuditId::new(),
            tenant_id: policy.tenant_id,
            actor_type: ActorType::Operator,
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
        sada_audit::seal(
            &mut record,
            &previous.unwrap_or_else(|| sada_audit::GENESIS_HASH.to_owned()),
        )
        .map_err(|_| RepositoryError::Integrity)?;
        sqlx::query(
            "INSERT INTO audit_events (audit_id, tenant_id, actor_type, actor_id, action,
                object_type, object_id, outcome, request_id, occurred_at, prev_hash,
                record_hash, metadata)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        )
        .bind(record.audit_id.as_uuid())
        .bind(record.tenant_id.as_uuid())
        .bind(record.actor_type.as_str())
        .bind(&record.actor_id)
        .bind(&record.action)
        .bind(&record.object_type)
        .bind(&record.object_id)
        .bind(&record.outcome)
        .bind(&record.request_id)
        .bind(record.occurred_at)
        .bind(&record.prev_hash)
        .bind(&record.record_hash)
        .bind(&record.metadata)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        tx.commit()
            .await
            .map_err(|_| RepositoryError::Unavailable)?;
        Ok(policy.clone())
    }

    async fn event_by_idempotency(
        &self,
        tenant_id: TenantId,
        idempotency_key: &str,
    ) -> Result<Option<(SecurityEvent, serde_json::Value)>, RepositoryError> {
        let row: Option<EventRow> =
            sqlx::query_as("SELECT * FROM events WHERE tenant_id = $1 AND idempotency_key = $2")
                .bind(tenant_id.as_uuid())
                .bind(idempotency_key)
                .fetch_optional(self.pool_ref())
                .await
                .map_err(|_| RepositoryError::Unavailable)?;
        row.map(|row| {
            let ingest_result = row.ingest_result.clone().unwrap_or(serde_json::Value::Null);
            event_from_row(row).map(|event| (event, ingest_result))
        })
        .transpose()
    }

    async fn active_incident(
        &self,
        tenant_id: TenantId,
        dedup_key: &str,
    ) -> Result<Option<Incident>, RepositoryError> {
        let row: Option<IncidentRow> = sqlx::query_as(
            "SELECT * FROM incidents
             WHERE tenant_id=$1 AND dedup_key=$2 AND status IN ('open','acknowledged')
             ORDER BY updated_at DESC LIMIT 1",
        )
        .bind(tenant_id.as_uuid())
        .bind(dedup_key)
        .fetch_optional(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        row.map(incident_from_row).transpose()
    }

    async fn incident(
        &self,
        tenant_id: TenantId,
        incident_id: IncidentId,
    ) -> Result<Option<Incident>, RepositoryError> {
        let row: Option<IncidentRow> =
            sqlx::query_as("SELECT * FROM incidents WHERE tenant_id=$1 AND incident_id=$2")
                .bind(tenant_id.as_uuid())
                .bind(incident_id.as_uuid())
                .fetch_optional(self.pool_ref())
                .await
                .map_err(|_| RepositoryError::Unavailable)?;
        row.map(incident_from_row).transpose()
    }

    async fn incidents(
        &self,
        tenant_id: TenantId,
        status: Option<IncidentStatus>,
        limit: i64,
    ) -> Result<Vec<Incident>, RepositoryError> {
        let rows: Vec<IncidentRow> = sqlx::query_as(
            "SELECT * FROM incidents
             WHERE tenant_id=$1 AND ($2::text IS NULL OR status = $2)
             ORDER BY updated_at DESC LIMIT $3",
        )
        .bind(tenant_id.as_uuid())
        .bind(status.map(IncidentStatus::as_str))
        .bind(limit)
        .fetch_all(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        rows.into_iter().map(incident_from_row).collect()
    }

    async fn transition_incident(
        &self,
        tenant_id: TenantId,
        incident_id: IncidentId,
        status: IncidentStatus,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Incident>, RepositoryError> {
        let mut tx = self
            .pool()
            .begin()
            .await
            .map_err(|_| RepositoryError::Unavailable)?;
        let row: Option<IncidentRow> = sqlx::query_as(
            "SELECT * FROM incidents WHERE tenant_id=$1 AND incident_id=$2 FOR UPDATE",
        )
        .bind(tenant_id.as_uuid())
        .bind(incident_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let current = incident_from_row(row)?;
        if !sada_incidents::is_allowed_transition(current.status, status) {
            return Err(RepositoryError::Conflict("illegal transition".to_owned()));
        }
        sqlx::query(
            "UPDATE incidents SET status=$3, updated_at=$4
             WHERE tenant_id=$1 AND incident_id=$2",
        )
        .bind(tenant_id.as_uuid())
        .bind(incident_id.as_uuid())
        .bind(status.as_str())
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        sqlx::query(
            "INSERT INTO incident_transitions (tenant_id, incident_id, from_status, to_status, reason, occurred_at)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(tenant_id.as_uuid())
        .bind(incident_id.as_uuid())
        .bind(current.status.as_str())
        .bind(status.as_str())
        .bind(reason)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        tx.commit()
            .await
            .map_err(|_| RepositoryError::Unavailable)?;
        Ok(Some(Incident {
            status,
            updated_at: now,
            ..current
        }))
    }

    async fn latest_audit_hash(&self, tenant_id: TenantId) -> Result<String, RepositoryError> {
        let hash: Option<String> = sqlx::query_scalar(
            "SELECT record_hash FROM audit_events WHERE tenant_id=$1 ORDER BY sequence DESC LIMIT 1",
        )
        .bind(tenant_id.as_uuid())
        .fetch_optional(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        Ok(hash.unwrap_or_else(|| sada_audit::GENESIS_HASH.to_owned()))
    }

    async fn audit_events(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<AuditEvent>, RepositoryError> {
        let rows: Vec<AuditRow> = sqlx::query_as(
            "SELECT audit_id, tenant_id, actor_type, actor_id, action, object_type, object_id,
                    outcome, request_id, occurred_at, prev_hash, record_hash, metadata
             FROM audit_events WHERE tenant_id=$1 ORDER BY sequence DESC LIMIT $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(limit)
        .fetch_all(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        rows.into_iter().map(audit_from_row).collect()
    }

    async fn notifications(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<SecurityNotification>, RepositoryError> {
        let rows: Vec<NotificationRow> = sqlx::query_as(
            "SELECT * FROM notifications WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(limit)
        .fetch_all(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        rows.into_iter().map(notification_from_row).collect()
    }

    async fn acknowledge_notification(
        &self,
        tenant_id: TenantId,
        notification_id: NotificationId,
        now: OffsetDateTime,
    ) -> Result<Option<SecurityNotification>, RepositoryError> {
        let row: Option<NotificationRow> = sqlx::query_as(
            "UPDATE notifications SET status='acknowledged', acknowledged_at=$3
             WHERE tenant_id=$1 AND notification_id=$2 AND status='pending'
             RETURNING *",
        )
        .bind(tenant_id.as_uuid())
        .bind(notification_id.as_uuid())
        .bind(now)
        .fetch_optional(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        row.map(notification_from_row).transpose()
    }

    async fn insert_intelligence(
        &self,
        record: &IntelligenceRecord,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "INSERT INTO intelligence_records (intelligence_id, tenant_id, indicator_type,
                indicator_hash, category, severity, confidence, source, provenance, status,
                first_seen_at, expires_at, revoked_at, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
             ON CONFLICT (tenant_id, indicator_hash, provenance) DO NOTHING",
        )
        .bind(record.intelligence_id.as_uuid())
        .bind(record.tenant_id.as_uuid())
        .bind(record.indicator_type.as_str())
        .bind(&record.indicator_hash)
        .bind(&record.category)
        .bind(record.severity.as_str())
        .bind(record.confidence.as_str())
        .bind(&record.source)
        .bind(&record.provenance)
        .bind(record.status.as_str())
        .bind(record.first_seen_at)
        .bind(record.expires_at)
        .bind(record.revoked_at)
        .bind(record.created_at)
        .execute(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        Ok(())
    }

    async fn intelligence(
        &self,
        tenant_id: TenantId,
        limit: i64,
    ) -> Result<Vec<IntelligenceRecord>, RepositoryError> {
        let rows: Vec<IntelligenceRow> = sqlx::query_as(
            "SELECT * FROM intelligence_records WHERE tenant_id=$1
             ORDER BY created_at DESC LIMIT $2",
        )
        .bind(tenant_id.as_uuid())
        .bind(limit)
        .fetch_all(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        rows.into_iter().map(intelligence_from_row).collect()
    }

    async fn revoke_intelligence(
        &self,
        tenant_id: TenantId,
        intelligence_id: IntelligenceId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<Option<IntelligenceRecord>, RepositoryError> {
        let row: Option<IntelligenceRow> = sqlx::query_as(
            "UPDATE intelligence_records
             SET status='revoked', revoked_at=$4, revoked_reason=$5
             WHERE tenant_id=$1 AND intelligence_id=$2 AND status <> 'revoked'
             RETURNING *",
        )
        .bind(tenant_id.as_uuid())
        .bind(intelligence_id.as_uuid())
        .bind(now)
        .bind(reason)
        .fetch_optional(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        row.map(intelligence_from_row).transpose()
    }

    async fn insert_evidence(&self, metadata: &EvidenceMetadata) -> Result<(), RepositoryError> {
        sqlx::query(
            "INSERT INTO evidence_metadata (evidence_id, tenant_id, incident_id, media_type,
                size_bytes, sha256_hex, source_ref, access_scope, retention_until, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(metadata.evidence_id.as_uuid())
        .bind(metadata.tenant_id.as_uuid())
        .bind(metadata.incident_id.map(|id| id.as_uuid()))
        .bind(&metadata.media_type)
        .bind(metadata.size_bytes)
        .bind(&metadata.sha256_hex)
        .bind(&metadata.source_ref)
        .bind(&metadata.access_scope)
        .bind(metadata.retention_until)
        .bind(metadata.created_at)
        .execute(self.pool_ref())
        .await
        .map_err(|error| match &error {
            sqlx::Error::Database(source) if source.is_unique_violation() => {
                RepositoryError::Conflict("evidence already registered".to_owned())
            }
            _ => RepositoryError::Unavailable,
        })?;
        Ok(())
    }

    async fn evidence(
        &self,
        tenant_id: TenantId,
        evidence_id: sada_domain::EvidenceId,
        access_scope: &str,
    ) -> Result<Option<EvidenceMetadata>, RepositoryError> {
        let row: Option<EvidenceRow> = sqlx::query_as(
            "SELECT * FROM evidence_metadata
             WHERE tenant_id=$1 AND evidence_id=$2 AND access_scope=$3",
        )
        .bind(tenant_id.as_uuid())
        .bind(evidence_id.as_uuid())
        .bind(access_scope)
        .fetch_optional(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        row.map(evidence_from_row).transpose()
    }

    async fn record_evidence_verification(
        &self,
        tenant_id: TenantId,
        evidence_id: sada_domain::EvidenceId,
        matched: bool,
        now: OffsetDateTime,
    ) -> Result<(), RepositoryError> {
        sqlx::query(
            "INSERT INTO evidence_verifications (tenant_id, evidence_id, matched, checked_at)
             VALUES ($1,$2,$3,$4)",
        )
        .bind(tenant_id.as_uuid())
        .bind(evidence_id.as_uuid())
        .bind(matched)
        .bind(now)
        .execute(self.pool_ref())
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        Ok(())
    }

    async fn commit(&self, commit: IngestCommit) -> Result<CommitOutcome, RepositoryError> {
        commit_ingest(self, commit).await
    }
}

fn identity_from_row(row: ServiceIdentityRow) -> Result<ServiceIdentity, RepositoryError> {
    let scopes = row
        .scopes
        .iter()
        .map(|scope| Scope::parse(scope))
        .collect::<Result<Vec<_>, DomainError>>()
        .map_err(|_| RepositoryError::Integrity)?;
    let status = match row.status.as_str() {
        "active" => IdentityStatus::Active,
        "revoked" => IdentityStatus::Revoked,
        _ => return Err(RepositoryError::Integrity),
    };
    Ok(ServiceIdentity {
        identity_id: row.identity_id,
        tenant_id: TenantId::from(row.tenant_id),
        name: row.name,
        key_id: row.key_id,
        secret_hash: row.secret_hash,
        scopes,
        status,
        created_at: row.created_at,
        last_used_at: row.last_used_at,
        revoked_at: row.revoked_at,
    })
}

fn event_from_row(row: EventRow) -> Result<SecurityEvent, RepositoryError> {
    let event_type =
        sada_domain::EventType::parse(&row.event_type).map_err(|_| RepositoryError::Integrity)?;
    let payload = sada_domain::EventPayload::from_value(event_type, row.payload)
        .map_err(|_| RepositoryError::Integrity)?;
    let evidence_status =
        EvidenceStatus::parse(&row.evidence_status).map_err(|_| RepositoryError::Integrity)?;
    Ok(SecurityEvent {
        event_id: sada_domain::EventId::from(row.event_id),
        tenant_id: TenantId::from(row.tenant_id),
        installation_id: sada_domain::InstallationId::from(row.installation_id),
        guild_id: GuildId(row.guild_id),
        event_type,
        occurred_at: row.occurred_at,
        observed_at: row.observed_at,
        received_at: row.received_at,
        subject_user_id: row.subject_user_id.map(UserId),
        actor_user_id: row.actor_user_id.map(UserId),
        payload,
        source_component: row.source_component,
        consent_version: row.consent_version,
        idempotency_key: row.idempotency_key,
        body_hash: row.body_hash,
        evidence_status,
        verification_method: row.verification_method,
    })
}

fn incident_from_row(row: IncidentRow) -> Result<Incident, RepositoryError> {
    Ok(Incident {
        incident_id: IncidentId::from(row.incident_id),
        tenant_id: TenantId::from(row.tenant_id),
        guild_id: GuildId(row.guild_id),
        subject_user_id: row.subject_user_id.map(UserId),
        status: IncidentStatus::parse(&row.status).map_err(|_| RepositoryError::Integrity)?,
        severity: Severity::parse(&row.severity).map_err(|_| RepositoryError::Integrity)?,
        title: row.title,
        summary: row.summary,
        dedup_key: row.dedup_key,
        risk_assessment_id: sada_domain::AssessmentId::from(row.risk_assessment_id),
        event_count: row.event_count,
        first_seen_at: row.first_seen_at,
        last_seen_at: row.last_seen_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })
}

fn audit_from_row(row: AuditRow) -> Result<AuditEvent, RepositoryError> {
    let actor_type = match row.actor_type.as_str() {
        "service_identity" => ActorType::ServiceIdentity,
        "system" => ActorType::System,
        "operator" => ActorType::Operator,
        _ => return Err(RepositoryError::Integrity),
    };
    Ok(AuditEvent {
        audit_id: sada_domain::AuditId::from(row.audit_id),
        tenant_id: TenantId::from(row.tenant_id),
        actor_type,
        actor_id: row.actor_id,
        action: row.action,
        object_type: row.object_type,
        object_id: row.object_id,
        outcome: row.outcome,
        request_id: row.request_id,
        occurred_at: row.occurred_at,
        prev_hash: row.prev_hash,
        record_hash: row.record_hash,
        metadata: row.metadata,
    })
}

fn notification_from_row(row: NotificationRow) -> Result<SecurityNotification, RepositoryError> {
    let status = match row.status.as_str() {
        "pending" => NotificationStatus::Pending,
        "acknowledged" => NotificationStatus::Acknowledged,
        _ => return Err(RepositoryError::Integrity),
    };
    Ok(SecurityNotification {
        notification_id: NotificationId::from(row.notification_id),
        tenant_id: TenantId::from(row.tenant_id),
        incident_id: IncidentId::from(row.incident_id),
        status,
        title: row.title,
        body: row.body,
        created_at: row.created_at,
        acknowledged_at: row.acknowledged_at,
    })
}

fn intelligence_from_row(row: IntelligenceRow) -> Result<IntelligenceRecord, RepositoryError> {
    Ok(IntelligenceRecord {
        intelligence_id: IntelligenceId::from(row.intelligence_id),
        tenant_id: TenantId::from(row.tenant_id),
        indicator_type: IndicatorType::parse(&row.indicator_type)
            .map_err(|_| RepositoryError::Integrity)?,
        indicator_hash: row.indicator_hash,
        category: row.category,
        severity: Severity::parse(&row.severity).map_err(|_| RepositoryError::Integrity)?,
        confidence: Confidence::parse(&row.confidence).map_err(|_| RepositoryError::Integrity)?,
        source: row.source,
        provenance: row.provenance,
        status: match row.status.as_str() {
            "active" => IntelligenceStatus::Active,
            "revoked" => IntelligenceStatus::Revoked,
            _ => return Err(RepositoryError::Integrity),
        },
        first_seen_at: row.first_seen_at,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
        created_at: row.created_at,
    })
}

fn evidence_from_row(row: EvidenceRow) -> Result<EvidenceMetadata, RepositoryError> {
    Ok(EvidenceMetadata {
        evidence_id: sada_domain::EvidenceId::from(row.evidence_id),
        tenant_id: TenantId::from(row.tenant_id),
        incident_id: row.incident_id.map(IncidentId::from),
        media_type: row.media_type,
        size_bytes: row.size_bytes,
        sha256_hex: row.sha256_hex,
        source_ref: row.source_ref,
        access_scope: row.access_scope,
        retention_until: row.retention_until,
        created_at: row.created_at,
    })
}
