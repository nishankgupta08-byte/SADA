//! Real HTTP tests over the assembled router.
//!
//! These tests exercise the same middleware, parsing, routing, application
//! services, and store port that production uses. They use the in-memory store
//! for deterministic behavior; PostgreSQL semantics are covered separately.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use sada_api::{build_router, AppState};
use sada_application::IngestResult;
use sada_domain::{
    Confidence, EvidenceId, EvidenceMetadata, IdentityStatus, IncidentStatus, IndicatorType,
    IntelligenceId, IntelligenceRecord, IntelligenceStatus, Scope, ServiceIdentity, Severity,
    TenantId, TenantPolicy,
};
use sada_integrations::{Envelope, ErrorEnvelope};
use sada_observability::{HealthReport, HealthStatus, Metrics, MetricsSnapshot};
use sada_testing::{
    clock::fixed_clock, identity as test_identity, ingest_envelope, policy as test_policy,
    signed_headers, MemoryStore,
};
use time::OffsetDateTime;
use tower::ServiceExt;

type TestResponse = (StatusCode, HeaderMap, serde_json::Value);

fn epoch_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_secs() as i64
}

fn state(store: MemoryStore, now: OffsetDateTime, limit: u32) -> Arc<AppState> {
    Arc::new(AppState::with_clock(
        Arc::new(store),
        Arc::new(Metrics::default()),
        limit,
        1_048_576,
        "http-test",
        fixed_clock(now),
    ))
}

fn request(
    method: Method,
    uri: &str,
    body: Vec<u8>,
    headers: Vec<(&str, String)>,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder.body(Body::from(body)).expect("valid request")
}

fn bearer(identity: &ServiceIdentity, secret: &str) -> Vec<(&'static str, String)> {
    vec![(
        "authorization",
        format!("Bearer sada_{}.{}", identity.key_id, secret),
    )]
}

async fn send(app: &Router, request: Request<Body>) -> TestResponse {
    let response = app.clone().oneshot(request).await.expect("router responds");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body is readable");
    let value = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("response body is JSON")
    };
    (status, headers, value)
}

fn error_code(body: &serde_json::Value) -> &str {
    body["error"]["code"]
        .as_str()
        .expect("error envelope has a code")
}

async fn assert_ok<T>(response: TestResponse) -> T
where
    T: serde::de::DeserializeOwned,
{
    assert_eq!(response.0, StatusCode::OK, "body: {}", response.2);
    let envelope: Envelope<T> = serde_json::from_value(response.2).expect("success envelope");
    assert_eq!(envelope.api_version, "v1");
    envelope.data
}

fn identity_with_all_scopes(tenant_id: TenantId) -> (ServiceIdentity, String) {
    test_identity(tenant_id, Scope::all().to_vec())
}

fn intelligence(tenant_id: TenantId, now: OffsetDateTime) -> IntelligenceRecord {
    IntelligenceRecord {
        intelligence_id: IntelligenceId::new(),
        tenant_id,
        indicator_type: IndicatorType::Domain,
        indicator_hash: "a".repeat(64),
        category: "phishing".to_owned(),
        severity: Severity::High,
        confidence: Confidence::High,
        source: "trusted-partner".to_owned(),
        provenance: "fixture".to_owned(),
        status: IntelligenceStatus::Active,
        first_seen_at: now,
        expires_at: None,
        revoked_at: None,
        created_at: now,
    }
}

fn evidence(tenant_id: TenantId, now: OffsetDateTime) -> EvidenceMetadata {
    EvidenceMetadata {
        evidence_id: sada_domain::EvidenceId::new(),
        tenant_id,
        incident_id: None,
        media_type: "image/png".to_owned(),
        size_bytes: 2048,
        sha256_hex: "b".repeat(64),
        source_ref: "fixture://artifact.png".to_owned(),
        access_scope: "restricted".to_owned(),
        retention_until: None,
        created_at: now,
    }
}

#[tokio::test]
async fn health_ready_and_metrics_report_real_process_state() {
    let store = MemoryStore::new();
    let now = OffsetDateTime::now_utc();
    let app = build_router(state(store, now, 100));

    let live = send(
        &app,
        request(Method::GET, "/health/live", Vec::new(), Vec::new()),
    )
    .await;
    assert_eq!(live.0, StatusCode::OK);
    assert_eq!(live.1["x-sada-api-version"], "v1");
    assert!(live.1.contains_key("x-request-id"));
    let report: HealthReport = serde_json::from_value(live.2.clone()).expect("health report");
    assert_eq!(report.status, HealthStatus::Up);
    assert_eq!(report.service, "sada");

    let ready = send(
        &app,
        request(Method::GET, "/health/ready", Vec::new(), Vec::new()),
    )
    .await;
    assert_eq!(ready.0, StatusCode::OK);
    let report: HealthReport = serde_json::from_value(ready.2.clone()).expect("readiness report");
    assert_eq!(report.status, HealthStatus::Up);
    assert!(report.components.iter().any(|item| item.name == "database"));

    let metrics = send(
        &app,
        request(Method::GET, "/metrics", Vec::new(), Vec::new()),
    )
    .await;
    assert_eq!(metrics.0, StatusCode::OK);
    let snapshot: MetricsSnapshot =
        serde_json::from_value(metrics.2.clone()).expect("metrics snapshot");
    assert!(snapshot.http_requests >= 3);
    // The metrics request's own in-flight guard is still held while its body is
    // serialized, so a truthful gauge reads 1 here.
    assert_eq!(snapshot.in_flight, 1);
}

#[tokio::test]
async fn authentication_rejects_missing_malformed_unknown_revoked_and_unscoped_callers() {
    let tenant = TenantId::new();
    let now = OffsetDateTime::now_utc();
    let store = MemoryStore::new();
    let (identity, secret) = identity_with_all_scopes(tenant);
    store.seed_identity(identity.clone());
    let (revoked, revoked_secret) = test_identity(tenant, Scope::all().to_vec());
    let mut revoked = revoked;
    revoked.status = IdentityStatus::Revoked;
    store.seed_identity(revoked.clone());
    let (unscoped, unscoped_secret) = test_identity(tenant, vec![Scope::IncidentsRead]);
    store.seed_identity(unscoped.clone());
    let app = build_router(state(store, now, 1000));
    let body = serde_json::to_vec(&ingest_envelope(tenant, now)).expect("serializes");

    let missing = send(
        &app,
        request(Method::POST, "/api/v1/events", body.clone(), Vec::new()),
    )
    .await;
    assert_eq!(missing.0, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&missing.2), "auth.missing");
    assert_eq!(missing.1["x-sada-api-version"], "v1");

    let malformed = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            body.clone(),
            vec![("authorization", "Bearer not-a-token".to_owned())],
        ),
    )
    .await;
    assert_eq!(malformed.0, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&malformed.2), "auth.malformed");

    let unknown = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            body.clone(),
            vec![("authorization", "Bearer sada_deadbeef.deadbeef".to_owned())],
        ),
    )
    .await;
    assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&unknown.2), "auth.unauthenticated");

    let wrong_secret = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            body.clone(),
            vec![(
                "authorization",
                format!("Bearer sada_{}.deadbeef", identity.key_id),
            )],
        ),
    )
    .await;
    assert_eq!(wrong_secret.0, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&wrong_secret.2), "auth.unauthenticated");

    let revoked_response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            body.clone(),
            bearer(&revoked, &revoked_secret),
        ),
    )
    .await;
    // Revoked keys are hidden at lookup time, so they are indistinguishable
    // from unknown keys on the wire. This avoids disclosing key state.
    assert_eq!(
        revoked_response.0,
        StatusCode::UNAUTHORIZED,
        "body: {}",
        revoked_response.2
    );
    assert_eq!(error_code(&revoked_response.2), "auth.unauthenticated");

    let unscoped_response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            body,
            bearer(&unscoped, &unscoped_secret),
        ),
    )
    .await;
    assert_eq!(unscoped_response.0, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&unscoped_response.2), "auth.forbidden");
    let error: ErrorEnvelope =
        serde_json::from_value(unscoped_response.2).expect("safe error envelope");
    assert_eq!(error.api_version, "v1");
    assert!(!error.error.message.contains(&secret));
}

#[tokio::test]
async fn signed_requests_are_bound_to_method_path_timestamp_and_body() {
    let tenant = TenantId::new();
    let now = OffsetDateTime::now_utc();
    let store = MemoryStore::new();
    let (identity, secret) = identity_with_all_scopes(tenant);
    store.seed_identity(identity.clone());
    store.seed_policy(test_policy(tenant, now));
    let app = build_router(state(store, now, 1000));
    let path = "/api/v1/events";
    let body = serde_json::to_vec(&ingest_envelope(tenant, now)).expect("serializes");
    let timestamp = epoch_seconds();

    let valid = send(
        &app,
        request(
            Method::POST,
            path,
            body.clone(),
            signed_headers(&secret, &identity.key_id, "POST", path, &body, timestamp),
        ),
    )
    .await;
    assert_eq!(valid.0, StatusCode::OK, "body: {}", valid.2);

    let stale_body = serde_json::to_vec(&ingest_envelope(tenant, now)).expect("serializes");
    let stale = send(
        &app,
        request(
            Method::POST,
            path,
            stale_body.clone(),
            signed_headers(
                &secret,
                &identity.key_id,
                "POST",
                path,
                &stale_body,
                timestamp - 1000,
            ),
        ),
    )
    .await;
    assert_eq!(stale.0, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&stale.2), "auth.stale_signature");

    let signed_body = serde_json::to_vec(&ingest_envelope(tenant, now)).expect("serializes");
    let changed_body = serde_json::to_vec(&ingest_envelope(tenant, now)).expect("serializes");
    let rebound = send(
        &app,
        request(
            Method::POST,
            path,
            changed_body,
            signed_headers(
                &secret,
                &identity.key_id,
                "POST",
                path,
                &signed_body,
                timestamp,
            ),
        ),
    )
    .await;
    assert_eq!(rebound.0, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&rebound.2), "auth.unauthenticated");

    let path_body = serde_json::to_vec(&ingest_envelope(tenant, now)).expect("serializes");
    let wrong_path = send(
        &app,
        request(
            Method::POST,
            path,
            path_body.clone(),
            signed_headers(
                &secret,
                &identity.key_id,
                "POST",
                "/api/v1/incidents",
                &path_body,
                timestamp,
            ),
        ),
    )
    .await;
    assert_eq!(wrong_path.0, StatusCode::UNAUTHORIZED);
    assert_eq!(error_code(&wrong_path.2), "auth.unauthenticated");
}

#[tokio::test]
async fn ingest_creates_assessment_incident_notification_and_verifiable_audit_chain() {
    let tenant = TenantId::new();
    let now = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_000_000_000_000)
        .expect("valid timestamp");
    let store = MemoryStore::new();
    let (identity, secret) = identity_with_all_scopes(tenant);
    store.seed_identity(identity.clone());
    store.seed_policy(test_policy(tenant, now));
    let app = build_router(state(store.clone(), now, 1000));
    let envelope = ingest_envelope(tenant, now);
    let body = serde_json::to_vec(&envelope).expect("serializes");

    let response = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            body,
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(response.0, StatusCode::OK, "body: {}", response.2);
    let request_id = response.1["x-request-id"]
        .to_str()
        .expect("request id header is text")
        .to_owned();
    assert!(!request_id.is_empty());
    let envelope: Envelope<IngestResult> =
        serde_json::from_value(response.2).expect("ingest envelope");
    assert_eq!(envelope.request_id, request_id);
    let submitted_event_id = envelope.data.event_id;
    let result = envelope.data;
    assert_eq!(result.event_id, submitted_event_id);
    assert!(!result.duplicate);
    assert!(result.score.is_some_and(|score| score >= 60));
    assert!(result.incident_id.is_some());
    assert!(result.notification_id.is_some());
    assert!(result.outcome.assessment_created);
    assert!(result.outcome.incident_created);
    assert!(result.outcome.notification_created);

    let snapshot = store.snapshot();
    assert_eq!(snapshot.events, 1);
    assert_eq!(snapshot.assessments, 1);
    assert_eq!(snapshot.incidents, 1);
    assert_eq!(snapshot.notifications, 1);
    assert!(snapshot.audit_events >= 1);
    let audit = store.audit_for(tenant);
    sada_audit::verify_chain(&audit).expect("stored audit chain verifies");

    let incidents: Vec<sada_domain::Incident> = assert_ok(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/incidents?status=open",
                Vec::new(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].incident_id, result.incident_id.unwrap());

    let notifications: Vec<sada_domain::SecurityNotification> = assert_ok(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/notifications",
                Vec::new(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(notifications.len(), 1);

    let audit_rows: Vec<sada_domain::AuditEvent> = assert_ok(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/audit",
                Vec::new(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert!(!audit_rows.is_empty());
    let mut served_chronological = audit_rows.clone();
    served_chronological.reverse();
    sada_audit::verify_chain(&served_chronological).expect("served audit chain verifies");
}

#[tokio::test]
async fn idempotent_replays_return_the_original_result_and_conflicts_are_rejected() {
    let tenant = TenantId::new();
    let now = OffsetDateTime::now_utc();
    let store = MemoryStore::new();
    let (identity, secret) = identity_with_all_scopes(tenant);
    store.seed_identity(identity.clone());
    store.seed_policy(test_policy(tenant, now));
    let metrics = Arc::new(Metrics::default());
    let app = build_router(Arc::new(AppState::with_clock(
        Arc::new(store.clone()),
        metrics.clone(),
        1000,
        1_048_576,
        "http-test",
        fixed_clock(now),
    )));
    let mut first_envelope = ingest_envelope(tenant, now);
    let first_body = serde_json::to_vec(&first_envelope).expect("serializes");

    let first: IngestResult = assert_ok(
        send(
            &app,
            request(
                Method::POST,
                "/api/v1/events",
                first_body.clone(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    let replay: IngestResult = assert_ok(
        send(
            &app,
            request(
                Method::POST,
                "/api/v1/events",
                first_body,
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert!(replay.duplicate);
    assert_eq!(replay.event_id, first.event_id);
    assert_eq!(replay.incident_id, first.incident_id);
    assert_eq!(store.snapshot().events, 1);
    assert_eq!(metrics.snapshot().events_ingested, 1);
    assert_eq!(metrics.snapshot().events_duplicate, 1);

    first_envelope.payload["mention_count"] = serde_json::json!(99);
    let conflicting = serde_json::to_vec(&first_envelope).expect("serializes");
    let conflict = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            conflicting,
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(conflict.0, StatusCode::CONFLICT);
    assert_eq!(error_code(&conflict.2), "idempotency.conflict");
    assert_eq!(store.snapshot().events, 1);
}

#[tokio::test]
async fn rate_limit_and_bad_payload_produce_safe_error_envelopes() {
    let tenant = TenantId::new();
    let now = OffsetDateTime::now_utc();
    let store = MemoryStore::new();
    let (identity, secret) = identity_with_all_scopes(tenant);
    store.seed_identity(identity.clone());
    store.seed_policy(test_policy(tenant, now));
    let metrics = Arc::new(Metrics::default());
    let app = build_router(Arc::new(AppState::with_clock(
        Arc::new(store),
        metrics.clone(),
        1,
        1_048_576,
        "http-test",
        fixed_clock(now),
    )));

    let first = send(
        &app,
        request(
            Method::GET,
            "/api/v1/incidents",
            Vec::new(),
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(first.0, StatusCode::OK);
    let limited = send(
        &app,
        request(
            Method::GET,
            "/api/v1/incidents",
            Vec::new(),
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(limited.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(error_code(&limited.2), "rate.limited");
    assert!(limited.1.contains_key(header::RETRY_AFTER));
    assert_eq!(metrics.snapshot().rate_limited, 1);

    let malformed = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            b"{".to_vec(),
            vec![(
                "authorization",
                format!("Bearer sada_{}.{}", identity.key_id, secret),
            )],
        ),
    )
    .await;
    assert_eq!(malformed.0, StatusCode::TOO_MANY_REQUESTS);

    let clean_store = MemoryStore::new();
    clean_store.seed_identity(identity.clone());
    let app = build_router(Arc::new(AppState::with_clock(
        Arc::new(clean_store),
        Arc::new(Metrics::default()),
        10,
        1_048_576,
        "http-test",
        fixed_clock(now),
    )));
    let clean_malformed = send(
        &app,
        request(
            Method::POST,
            "/api/v1/events",
            b"{".to_vec(),
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(clean_malformed.0, StatusCode::BAD_REQUEST);
    assert_eq!(error_code(&clean_malformed.2), "validation.failed");
    let error: ErrorEnvelope = serde_json::from_value(clean_malformed.2).expect("error envelope");
    assert!(!error.error.retryable);
}

#[tokio::test]
async fn write_read_transition_and_revoke_routes_are_tenant_scoped() {
    let tenant = TenantId::new();
    let other_tenant = TenantId::new();
    let now = OffsetDateTime::from_unix_timestamp_nanos(1_700_000_100_000_000_000)
        .expect("valid timestamp");
    let store = MemoryStore::new();
    store.seed_tenant(other_tenant);
    let (identity, secret) = identity_with_all_scopes(tenant);
    store.seed_identity(identity.clone());
    store.seed_policy(test_policy(tenant, now));
    let (other, other_secret) = identity_with_all_scopes(other_tenant);
    store.seed_identity(other.clone());
    let app = build_router(state(store, now, 1000));

    let envelope = ingest_envelope(tenant, now);
    let ingest_body = serde_json::to_vec(&envelope).expect("serializes");
    let ingested: IngestResult = assert_ok(
        send(
            &app,
            request(
                Method::POST,
                "/api/v1/events",
                ingest_body,
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    let incident_id = ingested.incident_id.expect("incident created");

    let transition_status = send(
        &app,
        request(
            Method::POST,
            &format!("/api/v1/incidents/{incident_id}/transition"),
            serde_json::to_vec(&serde_json::json!({
                "status": "acknowledged",
                "reason": "analyst review started"
            }))
            .expect("serializes"),
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(
        transition_status.0,
        StatusCode::OK,
        "body: {}",
        transition_status.2
    );
    let transitioned: sada_domain::Incident = assert_ok(transition_status).await;
    assert_eq!(transitioned.status, IncidentStatus::Acknowledged);

    let notifications: Vec<sada_domain::SecurityNotification> = assert_ok(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/notifications",
                Vec::new(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    let notification_id = notifications[0].notification_id;
    let ack: sada_integrations::AcknowledgeNotification = assert_ok(
        send(
            &app,
            request(
                Method::POST,
                &format!("/api/v1/notifications/{notification_id}/ack"),
                Vec::new(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert!(ack.acknowledged);
    assert_eq!(ack.notification_id, notification_id);

    let intel = intelligence(tenant, now);
    let intel_body = serde_json::to_vec(&intel).expect("serializes");
    let created = send(
        &app,
        request(
            Method::POST,
            "/api/v1/intelligence",
            intel_body.clone(),
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(created.0, StatusCode::CREATED, "body: {}", created.2);
    let listed: Vec<IntelligenceRecord> = assert_ok(
        send(
            &app,
            request(
                Method::GET,
                "/api/v1/intelligence",
                Vec::new(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(listed.len(), 1);

    let cross_tenant = send(
        &app,
        request(
            Method::POST,
            "/api/v1/intelligence",
            intel_body,
            bearer(&other, &other_secret),
        ),
    )
    .await;
    assert_eq!(cross_tenant.0, StatusCode::FORBIDDEN);
    assert_eq!(error_code(&cross_tenant.2), "auth.forbidden");

    let revoked = send(
        &app,
        request(
            Method::POST,
            &format!("/api/v1/intelligence/{}/revoke", intel.intelligence_id),
            serde_json::to_vec(&serde_json::json!({
                "status": "revoked",
                "reason": "source retracted"
            }))
            .expect("serializes"),
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(revoked.0, StatusCode::OK, "body: {}", revoked.2);
    let revoked: IntelligenceRecord = assert_ok(revoked).await;
    assert_eq!(revoked.status, IntelligenceStatus::Revoked);

    let item = evidence(tenant, now);
    let evidence_body = serde_json::to_vec(&item).expect("serializes");
    let created = send(
        &app,
        request(
            Method::POST,
            "/api/v1/evidence",
            evidence_body,
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(created.0, StatusCode::CREATED, "body: {}", created.2);
    let fetched: EvidenceMetadata = assert_ok(
        send(
            &app,
            request(
                Method::GET,
                &format!(
                    "/api/v1/evidence/{}?access_scope=restricted",
                    item.evidence_id
                ),
                Vec::new(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(fetched.evidence_id, item.evidence_id);

    let missing = send(
        &app,
        request(
            Method::GET,
            &format!("/api/v1/evidence/{}", EvidenceId::new()),
            Vec::new(),
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(error_code(&missing.2), "resource.not_found");
}

#[tokio::test]
async fn policy_changes_require_current_version_and_reject_cross_tenant_writes() {
    let tenant = TenantId::new();
    let other = TenantId::new();
    let now = OffsetDateTime::now_utc();
    let store = MemoryStore::new();
    store.seed_tenant(other);
    let (identity, secret) = identity_with_all_scopes(tenant);
    store.seed_identity(identity.clone());
    let current = test_policy(tenant, now);
    store.seed_policy(current.clone());
    let (other_identity, other_secret) = identity_with_all_scopes(other);
    store.seed_identity(other_identity.clone());
    let app = build_router(state(store, now, 1000));

    let mut next = current.clone();
    next.version = "policy-test-2".to_owned();
    next.mass_mention_threshold = 5;
    let request_body = serde_json::to_vec(&serde_json::json!({
        "expected_version": current.version,
        "next": next,
        "reason": "raise threshold after review"
    }))
    .expect("serializes");

    let updated: TenantPolicy = assert_ok(
        send(
            &app,
            request(
                Method::PUT,
                "/api/v1/policy",
                request_body.clone(),
                bearer(&identity, &secret),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(updated.version, "policy-test-2");
    assert_eq!(updated.mass_mention_threshold, 5);

    let stale = send(
        &app,
        request(
            Method::PUT,
            "/api/v1/policy",
            request_body,
            bearer(&identity, &secret),
        ),
    )
    .await;
    assert_eq!(stale.0, StatusCode::CONFLICT, "body: {}", stale.2);
    assert_eq!(error_code(&stale.2), "idempotency.conflict");

    let cross_tenant = send(
        &app,
        request(
            Method::PUT,
            "/api/v1/policy",
            serde_json::to_vec(&serde_json::json!({
                "expected_version": "policy-test",
                "next": current,
                "reason": "attempt cross tenant write"
            }))
            .expect("serializes"),
            bearer(&other_identity, &other_secret),
        ),
    )
    .await;
    assert_eq!(
        cross_tenant.0,
        StatusCode::FORBIDDEN,
        "body: {}",
        cross_tenant.2
    );
    assert_eq!(error_code(&cross_tenant.2), "auth.forbidden");
}
