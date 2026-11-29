//! PostgreSQL integration tests against a disposable test database.
//!
//! Set `TEST_DATABASE_URL` to a throwaway PostgreSQL database before running.
//! Every test creates uniquely named tenants and never deletes unrelated rows.
//! When the variable is absent the tests print a clear skip notice; CI always
//! supplies it, so CI results are real database evidence.

use std::sync::Arc;

use sada_application::{interfaces::Store, IngestResult, IngestService};
use sada_audit::GENESIS_HASH;
use sada_database::{connect, migrate, PgStore};
use sada_domain::{
    AssessmentId, Confidence, DomainError, GuildId, IdentityStatus, Incident, IncidentId,
    IncidentStatus, InstallationId, RepositoryError, RiskAssessment, RiskFactor, Scope,
    SecurityEvent, ServiceIdentity, Severity, TenantId, TenantPolicy, UserId,
};
use sada_events::build_event;
use sada_security::{generate_key_material, hash_secret};
use sada_testing::{clock::fixed_clock, ingest_envelope, policy as test_policy};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

async fn setup() -> Option<PgStore> {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("SKIP: TEST_DATABASE_URL is not set; PostgreSQL tests did not run");
        return None;
    };
    if url.trim().is_empty() {
        eprintln!("SKIP: TEST_DATABASE_URL is empty; PostgreSQL tests did not run");
        return None;
    }
    let store = connect(&url)
        .await
        .expect("TEST_DATABASE_URL must point to a reachable disposable PostgreSQL database");
    migrate(&store).await.expect("migrations must apply");
    Some(store)
}

async fn insert_tenant(pool: &PgPool, tenant_id: TenantId) {
    sqlx::query("INSERT INTO tenants (tenant_id, name, created_at) VALUES ($1,$2,$3)")
        .bind(tenant_id.as_uuid())
        .bind(format!("test-{tenant_id}"))
        .bind(OffsetDateTime::now_utc())
        .execute(pool)
        .await
        .expect("tenant insert");
}

async fn insert_identity(
    pool: &PgPool,
    tenant_id: TenantId,
    scopes: &[Scope],
) -> (ServiceIdentity, String) {
    let (key_id, secret) = generate_key_material();
    let identity = ServiceIdentity {
        identity_id: Uuid::new_v4(),
        tenant_id,
        name: "integration-installation".to_owned(),
        key_id,
        secret_hash: hash_secret(&secret),
        scopes: scopes.to_vec(),
        status: IdentityStatus::Active,
        created_at: OffsetDateTime::now_utc(),
        last_used_at: None,
        revoked_at: None,
    };
    let scope_values: Vec<String> = scopes
        .iter()
        .map(|scope| scope.as_str().to_owned())
        .collect();
    sqlx::query(
        "INSERT INTO service_identities
            (identity_id, tenant_id, name, key_id, secret_hash, scopes, status, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,'active',$7)",
    )
    .bind(identity.identity_id)
    .bind(tenant_id.as_uuid())
    .bind(&identity.name)
    .bind(&identity.key_id)
    .bind(&identity.secret_hash)
    .bind(&scope_values)
    .bind(identity.created_at)
    .execute(pool)
    .await
    .expect("identity insert");
    (identity, secret)
}

async fn insert_policy(pool: &PgPool, policy: &TenantPolicy) {
    sqlx::query(
        "INSERT INTO tenant_policies (
            tenant_id, version, mass_mention_threshold, mass_mention_window_seconds,
            join_burst_threshold, join_burst_window_seconds, admin_action_threshold,
            admin_action_window_seconds, incident_score_threshold, alert_score_threshold,
            updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
    )
    .bind(policy.tenant_id.as_uuid())
    .bind(&policy.version)
    .bind(i32::try_from(policy.mass_mention_threshold).expect("schema fits INTEGER"))
    .bind(i32::try_from(policy.mass_mention_window_seconds).expect("schema fits INTEGER"))
    .bind(i32::try_from(policy.join_burst_threshold).expect("schema fits INTEGER"))
    .bind(i32::try_from(policy.join_burst_window_seconds).expect("schema fits INTEGER"))
    .bind(i32::try_from(policy.admin_action_threshold).expect("schema fits INTEGER"))
    .bind(i32::try_from(policy.admin_action_window_seconds).expect("schema fits INTEGER"))
    .bind(i16::from(policy.incident_score_threshold))
    .bind(i16::from(policy.alert_score_threshold))
    .bind(policy.updated_at)
    .execute(pool)
    .await
    .expect("policy insert");
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    let query = format!("SELECT COUNT(*) FROM {table}");
    sqlx::query_scalar(&query)
        .fetch_one(pool)
        .await
        .expect("count query")
}

#[tokio::test]
async fn connectivity_and_migrations_create_the_expected_schema() {
    let Some(store) = setup().await else {
        return;
    };
    store.ping().await.expect("store ping succeeds");
    let pool = store.pool();
    let migrations: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM _sqlx_migrations WHERE success")
        .fetch_one(&pool)
        .await
        .expect("migration table exists");
    assert!(migrations >= 1, "checked-in migrations must be applied");

    for table in [
        "tenants",
        "service_identities",
        "tenant_policies",
        "events",
        "assessments",
        "incidents",
        "incident_events",
        "incident_transitions",
        "audit_events",
        "notifications",
        "intelligence_records",
        "evidence_metadata",
        "evidence_verifications",
    ] {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables
             WHERE table_schema = 'public' AND table_name = $1)",
        )
        .bind(table)
        .fetch_one(&pool)
        .await
        .expect("information_schema query");
        assert!(exists, "missing table {table}");
    }

    let tenant = TenantId::new();
    insert_tenant(&pool, tenant).await;
    let stored: Uuid = sqlx::query_scalar("SELECT tenant_id FROM tenants WHERE tenant_id = $1")
        .bind(tenant.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("tenant readback");
    assert_eq!(stored, tenant.as_uuid());
}

#[tokio::test]
async fn schema_constraints_reject_invalid_rows_and_audit_mutation() {
    let Some(store) = setup().await else {
        return;
    };
    let pool = store.pool();
    let tenant = TenantId::new();
    insert_tenant(&pool, tenant).await;

    let invalid_secret = sqlx::query(
        "INSERT INTO service_identities
            (identity_id, tenant_id, name, key_id, secret_hash, scopes, status, created_at)
         VALUES ($1,$2,'bad','bad-key','not-a-digest',ARRAY['events:write'],'active',$3)",
    )
    .bind(Uuid::new_v4())
    .bind(tenant.as_uuid())
    .bind(OffsetDateTime::now_utc())
    .execute(&pool)
    .await;
    assert!(
        invalid_secret.is_err(),
        "secret_hash check must reject plain text"
    );

    let orphan_event = sqlx::query(
        "INSERT INTO events
            (event_id, tenant_id, installation_id, guild_id, event_type, occurred_at,
             observed_at, received_at, payload, source_component, consent_version,
             idempotency_key, body_hash, evidence_status, verification_method, created_at)
         VALUES ($1,$2,$3,1,'mass_mention',$4,$4,$4,'{}','test','c1','i1',
                 repeat('a',64),'verified','test',$4)",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .bind(OffsetDateTime::now_utc())
    .execute(&pool)
    .await;
    assert!(orphan_event.is_err(), "events must reference a real tenant");

    let audit_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_events
            (audit_id, tenant_id, sequence, actor_type, actor_id, action, object_type,
             object_id, outcome, request_id, occurred_at, prev_hash, record_hash, metadata)
         VALUES ($1,$2,1,'system','test','test.action','test','obj','ok','req',$3,$4,$5,'{}')",
    )
    .bind(audit_id)
    .bind(tenant.as_uuid())
    .bind(OffsetDateTime::now_utc())
    .bind(GENESIS_HASH)
    .bind(hash_secret(&Uuid::new_v4().to_string()))
    .execute(&pool)
    .await
    .expect("audit insert");
    let mutation = sqlx::query("UPDATE audit_events SET outcome = 'changed' WHERE audit_id = $1")
        .bind(audit_id)
        .execute(&pool)
        .await;
    assert!(mutation.is_err(), "audit_events must be append-only");
}

#[tokio::test]
async fn ingest_commit_is_atomic_and_tenant_scoped() {
    let Some(store) = setup().await else {
        return;
    };
    let pool = store.pool();
    let tenant = TenantId::new();
    let other = TenantId::new();
    insert_tenant(&pool, tenant).await;
    insert_tenant(&pool, other).await;
    let (identity, _secret) = insert_identity(&pool, tenant, Scope::all()).await;
    let now = OffsetDateTime::now_utc();
    insert_policy(&pool, &test_policy(tenant, now)).await;

    let envelope = ingest_envelope(tenant, now);
    let idempotency_key = envelope.idempotency_key.clone();
    let service = IngestService::new(Arc::new(store.clone()), fixed_clock(now));
    let result: IngestResult = service
        .ingest(&identity, envelope, "pg-ingest-1")
        .await
        .expect("valid ingest");
    assert!(!result.duplicate);
    assert!(result.score.is_some_and(|score| score >= 60));
    let incident_id = result.incident_id.expect("incident created");

    assert!(count(&pool, "events").await >= 1);
    let tenant_events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE tenant_id = $1")
        .bind(tenant.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("event count");
    assert_eq!(tenant_events, 1);
    let tenant_assessments: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM assessments WHERE tenant_id = $1")
            .bind(tenant.as_uuid())
            .fetch_one(&pool)
            .await
            .expect("assessment count");
    assert_eq!(tenant_assessments, 1);

    let (stored_event, stored_result) = store
        .event_by_idempotency(tenant, &idempotency_key)
        .await
        .expect("idempotency lookup")
        .expect("stored event");
    assert_eq!(stored_event.idempotency_key, idempotency_key);
    let replay_result: IngestResult = serde_json::from_value(stored_result).expect("stored result");
    assert_eq!(replay_result.event_id, result.event_id);

    let incidents = store.incidents(tenant, None, 20).await.expect("incidents");
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].incident_id, incident_id);
    let notifications = store
        .notifications(tenant, 20)
        .await
        .expect("notifications");
    assert_eq!(notifications.len(), 1);

    let mut audit = store.audit_events(tenant, 100).await.expect("audit rows");
    audit.reverse();
    assert!(!audit.is_empty());
    sada_audit::verify_chain(&audit).expect("persisted audit chain verifies");
    let latest = store.latest_audit_hash(tenant).await.expect("latest hash");
    assert_eq!(latest, audit.last().expect("audit row").record_hash);

    assert!(store
        .event_by_idempotency(other, &idempotency_key)
        .await
        .expect("other tenant lookup")
        .is_none());
    assert!(store
        .incident(other, incident_id)
        .await
        .expect("other tenant incident")
        .is_none());
    assert!(store
        .incidents(other, None, 20)
        .await
        .expect("other tenant incidents")
        .is_empty());
    assert!(store
        .audit_events(other, 100)
        .await
        .expect("other tenant audit")
        .is_empty());
    assert!(store
        .notifications(other, 20)
        .await
        .expect("other tenant notifications")
        .is_empty());
}

#[tokio::test]
async fn idempotency_conflict_does_not_persist_a_second_event() {
    let Some(store) = setup().await else {
        return;
    };
    let pool = store.pool();
    let tenant = TenantId::new();
    insert_tenant(&pool, tenant).await;
    let (identity, _secret) = insert_identity(&pool, tenant, Scope::all()).await;
    let now = OffsetDateTime::now_utc();
    insert_policy(&pool, &test_policy(tenant, now)).await;
    let service = IngestService::new(Arc::new(store.clone()), fixed_clock(now));

    let mut envelope = ingest_envelope(tenant, now);
    service
        .ingest(&identity, envelope.clone(), "pg-conflict-1")
        .await
        .expect("first ingest");
    envelope.payload["mention_count"] = serde_json::json!(999);
    let conflict = service
        .ingest(&identity, envelope, "pg-conflict-2")
        .await
        .expect_err("changed body under the same key must conflict");
    assert!(matches!(
        conflict,
        sada_application::AppError::Domain(DomainError::Conflict(_))
    ));
    let tenant_events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE tenant_id = $1")
        .bind(tenant.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("event count");
    assert_eq!(tenant_events, 1);
}

#[tokio::test]
async fn failed_commit_rolls_back_event_and_assessment() {
    let Some(store) = setup().await else {
        return;
    };
    let pool = store.pool();
    let tenant = TenantId::new();
    insert_tenant(&pool, tenant).await;
    let (identity, _secret) = insert_identity(&pool, tenant, Scope::all()).await;
    let now = OffsetDateTime::now_utc();
    let event: SecurityEvent = build_event(
        ingest_envelope(tenant, now),
        tenant,
        InstallationId::from(identity.identity_id),
        now,
    )
    .expect("valid event");
    let event_id = event.event_id;
    let assessment = RiskAssessment {
        assessment_id: AssessmentId::new(),
        event_id,
        tenant_id: tenant,
        score: 80,
        severity: Severity::High,
        confidence: Confidence::High,
        factors: vec![RiskFactor::new(
            "fixture",
            "deterministic rollback fixture",
            80,
            "80",
        )],
        policy_version: "policy-test".to_owned(),
        scorer_version: "test".to_owned(),
        explanation: "fixture assessment".to_owned(),
        created_at: now,
    };
    // A missing assessment foreign key makes the incident insert fail after the
    // event and assessment inserts have already happened inside the transaction.
    let incident = Incident {
        incident_id: IncidentId::new(),
        tenant_id: tenant,
        guild_id: GuildId(123_456_789_012_345_678),
        subject_user_id: Some(UserId(987_654_321_012_345_678)),
        status: IncidentStatus::Open,
        severity: Severity::High,
        title: "rollback fixture".to_owned(),
        summary: "must not persist".to_owned(),
        dedup_key: "rollback-fixture".to_owned(),
        risk_assessment_id: AssessmentId::new(),
        event_count: 1,
        first_seen_at: now,
        last_seen_at: now,
        created_at: now,
        updated_at: now,
    };
    let commit = sada_application::interfaces::IngestCommit {
        event,
        assessment: Some(assessment),
        incident_created: Some(incident),
        incident_updated: None,
        notification: None,
        audit: Vec::new(),
    };
    let outcome = store.commit(commit).await;
    assert!(matches!(outcome, Err(RepositoryError::Unavailable)));

    let events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events WHERE event_id = $1")
        .bind(event_id.as_uuid())
        .fetch_one(&pool)
        .await
        .expect("event count");
    let assessments: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM assessments WHERE event_id = $1")
            .bind(event_id.as_uuid())
            .fetch_one(&pool)
            .await
            .expect("assessment count");
    assert_eq!(events, 0, "failed commit must roll back the event");
    assert_eq!(
        assessments, 0,
        "failed commit must roll back the assessment"
    );
}
