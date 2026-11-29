//! Atomic ingest transaction.
//!
//! An advisory lock serializes audit-chain appends per tenant. Without it two
//! concurrent ingests could both read the same predecessor and produce a
//! forked chain. The lock is transaction-scoped, so a rollback releases it.

use crate::connection::PgStore;
use sada_application::interfaces::{CommitOutcome, IngestCommit, IngestResult};
use sada_domain::RepositoryError;

pub(crate) async fn commit_ingest(
    store: &PgStore,
    commit: IngestCommit,
) -> Result<CommitOutcome, RepositoryError> {
    let mut tx = store
        .pool_ref()
        .begin()
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
    let tenant = commit.event.tenant_id;
    let tenant_key = tenant.to_string();

    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(&tenant_key)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;

    let event = &commit.event;
    let inserted = sqlx::query(
        "INSERT INTO events (event_id, tenant_id, installation_id, guild_id, event_type,
            occurred_at, observed_at, received_at, subject_user_id, actor_user_id, payload,
            source_component, consent_version, idempotency_key, body_hash, evidence_status,
            verification_method, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
         ON CONFLICT (tenant_id, idempotency_key) DO NOTHING",
    )
    .bind(event.event_id.as_uuid())
    .bind(tenant.as_uuid())
    .bind(event.installation_id.as_uuid())
    .bind(event.guild_id.0)
    .bind(event.event_type.as_str())
    .bind(event.occurred_at)
    .bind(event.observed_at)
    .bind(event.received_at)
    .bind(event.subject_user_id.map(|id| id.0))
    .bind(event.actor_user_id.map(|id| id.0))
    .bind(serde_json::to_value(&event.payload).map_err(|_| RepositoryError::Integrity)?)
    .bind(&event.source_component)
    .bind(&event.consent_version)
    .bind(&event.idempotency_key)
    .bind(&event.body_hash)
    .bind(event.evidence_status.as_str())
    .bind(&event.verification_method)
    .bind(event.received_at)
    .execute(&mut *tx)
    .await
    .map_err(|_| RepositoryError::Unavailable)?;
    if inserted.rows_affected() != 1 {
        return Err(RepositoryError::Conflict(
            "idempotency key was claimed by a concurrent ingest".to_owned(),
        ));
    }

    let mut outcome = CommitOutcome {
        assessment_created: false,
        incident_created: false,
        incident_updated: false,
        notification_created: false,
    };

    if let Some(assessment) = &commit.assessment {
        sqlx::query(
            "INSERT INTO assessments (assessment_id, event_id, tenant_id, score, severity,
                confidence, factors, policy_version, scorer_version, explanation, created_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        )
        .bind(assessment.assessment_id.as_uuid())
        .bind(assessment.event_id.as_uuid())
        .bind(tenant.as_uuid())
        .bind(i16::from(assessment.score))
        .bind(assessment.severity.as_str())
        .bind(assessment.confidence.as_str())
        .bind(serde_json::to_value(&assessment.factors).map_err(|_| RepositoryError::Integrity)?)
        .bind(&assessment.policy_version)
        .bind(&assessment.scorer_version)
        .bind(&assessment.explanation)
        .bind(assessment.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        outcome.assessment_created = true;
    }

    let incident_id = if let Some(incident) = &commit.incident_created {
        sqlx::query(
            "INSERT INTO incidents (incident_id, tenant_id, guild_id, subject_user_id, status,
                severity, title, summary, dedup_key, risk_assessment_id, event_count,
                first_seen_at, last_seen_at, created_at, updated_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
        )
        .bind(incident.incident_id.as_uuid())
        .bind(tenant.as_uuid())
        .bind(incident.guild_id.0)
        .bind(incident.subject_user_id.map(|id| id.0))
        .bind(incident.status.as_str())
        .bind(incident.severity.as_str())
        .bind(&incident.title)
        .bind(&incident.summary)
        .bind(&incident.dedup_key)
        .bind(incident.risk_assessment_id.as_uuid())
        .bind(incident.event_count)
        .bind(incident.first_seen_at)
        .bind(incident.last_seen_at)
        .bind(incident.created_at)
        .bind(incident.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        outcome.incident_created = true;
        Some(incident.incident_id)
    } else if let Some(incident) = &commit.incident_updated {
        let result = sqlx::query(
            "UPDATE incidents SET status=$4, severity=$5, title=$6, summary=$7,
                risk_assessment_id=$8, event_count=$9, first_seen_at=$10, last_seen_at=$11,
                updated_at=$12
             WHERE tenant_id=$1 AND incident_id=$2 AND updated_at=$3",
        )
        .bind(tenant.as_uuid())
        .bind(incident.incident_id.as_uuid())
        .bind(incident.updated_at)
        .bind(incident.status.as_str())
        .bind(incident.severity.as_str())
        .bind(&incident.title)
        .bind(&incident.summary)
        .bind(incident.risk_assessment_id.as_uuid())
        .bind(incident.event_count)
        .bind(incident.first_seen_at)
        .bind(incident.last_seen_at)
        .bind(incident.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        if result.rows_affected() != 1 {
            return Err(RepositoryError::Conflict(
                "incident changed during ingest".to_owned(),
            ));
        }
        outcome.incident_updated = true;
        Some(incident.incident_id)
    } else {
        None
    };

    if let Some(incident_id) = incident_id {
        sqlx::query(
            "INSERT INTO incident_events (tenant_id, incident_id, event_id, observed_at)
             VALUES ($1,$2,$3,$4)",
        )
        .bind(tenant.as_uuid())
        .bind(incident_id.as_uuid())
        .bind(event.event_id.as_uuid())
        .bind(event.observed_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
    }

    let mut previous: Option<String> = sqlx::query_scalar(
        "SELECT record_hash FROM audit_events WHERE tenant_id=$1 ORDER BY sequence DESC LIMIT 1",
    )
    .bind(tenant.as_uuid())
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| RepositoryError::Unavailable)?;
    for record in &commit.audit {
        let mut sealed = record.clone();
        let prev = previous
            .clone()
            .unwrap_or_else(|| sada_audit::GENESIS_HASH.to_owned());
        sada_audit::seal(&mut sealed, &prev).map_err(|_| RepositoryError::Integrity)?;
        sqlx::query(
            "INSERT INTO audit_events (audit_id, tenant_id, actor_type, actor_id, action,
                object_type, object_id, outcome, request_id, occurred_at, prev_hash,
                record_hash, metadata)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        )
        .bind(sealed.audit_id.as_uuid())
        .bind(tenant.as_uuid())
        .bind(sealed.actor_type.as_str())
        .bind(&sealed.actor_id)
        .bind(&sealed.action)
        .bind(&sealed.object_type)
        .bind(&sealed.object_id)
        .bind(&sealed.outcome)
        .bind(&sealed.request_id)
        .bind(sealed.occurred_at)
        .bind(&sealed.prev_hash)
        .bind(&sealed.record_hash)
        .bind(&sealed.metadata)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        previous = Some(sealed.record_hash);
    }

    if let Some(notification) = &commit.notification {
        sqlx::query(
            "INSERT INTO notifications (notification_id, tenant_id, incident_id, status,
                title, body, created_at, acknowledged_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(notification.notification_id.as_uuid())
        .bind(tenant.as_uuid())
        .bind(notification.incident_id.as_uuid())
        .bind(notification.status.as_str())
        .bind(&notification.title)
        .bind(&notification.body)
        .bind(notification.created_at)
        .bind(notification.acknowledged_at)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
        outcome.notification_created = true;
    }

    let response = IngestResult {
        event_id: event.event_id,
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
    let response = serde_json::to_value(response).map_err(|_| RepositoryError::Integrity)?;
    sqlx::query("UPDATE events SET ingest_result=$2 WHERE event_id=$1")
        .bind(event.event_id.as_uuid())
        .bind(response)
        .execute(&mut *tx)
        .await
        .map_err(|_| RepositoryError::Unavailable)?;

    tx.commit()
        .await
        .map_err(|_| RepositoryError::Unavailable)?;
    Ok(outcome)
}

// Compile-time guard that the transaction helper is only reachable through the
// store port. Keeping this private prevents callers from bypassing the port.
