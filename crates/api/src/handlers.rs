//! Transport handlers. Every domain decision is delegated to application
//! services; handlers only parse, call, count, and serialize.

use std::str::FromStr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use sada_application::{
    acknowledge_notification, list_audit, list_incidents, list_intelligence, list_notifications,
    register_evidence, revoke_intelligence, store_intelligence, transition_incident, update_policy,
};
use sada_domain::{
    DomainError, EvidenceMetadata, IncidentId, IncidentStatus, IntelligenceRecord, NotificationId,
    TenantPolicy,
};
use sada_events::EventEnvelope;
use sada_integrations::{AcknowledgeNotification, Envelope};
use sada_observability::{ComponentHealth, HealthReport};
use sada_policy::PolicyChange;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::{parse_body, Authenticated};
use crate::error::{ok_response, ApiError, ApiResult};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_limit() -> i64 {
    50
}

#[derive(Debug, Deserialize)]
pub struct TransitionBody {
    status: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
pub struct PolicyChangeBody {
    expected_version: String,
    next: TenantPolicy,
    reason: String,
}

impl From<PolicyChangeBody> for PolicyChange {
    fn from(value: PolicyChangeBody) -> Self {
        Self {
            expected_version: value.expected_version,
            next: value.next,
            reason: value.reason,
        }
    }
}

pub async fn live(State(state): State<Arc<AppState>>) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let report = HealthReport::new(
        &state.version,
        state.clock.now(),
        vec![ComponentHealth::up("api", "accepting requests")],
    );
    ok_response(StatusCode::OK, report, &request_id)
}

pub async fn ready(State(state): State<Arc<AppState>>) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let database = match state.store.ping().await {
        Ok(()) => ComponentHealth::up("database", "reachable"),
        Err(error) => ComponentHealth::down("database", error.code()),
    };
    let report = HealthReport::new(
        &state.version,
        state.clock.now(),
        vec![ComponentHealth::up("api", "accepting requests"), database],
    );
    let status = if report.status == sada_observability::HealthStatus::Up {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    ok_response(status, report, &request_id)
}

pub async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let request_id = Uuid::new_v4().to_string();
    ok_response(StatusCode::OK, state.metrics.snapshot(), &request_id)
}

pub async fn ingest_event(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    body: Bytes,
) -> ApiResult<Response> {
    let envelope: EventEnvelope = parse_body(body, &authenticated.request_id)?;
    let result = state
        .ingest
        .ingest(&authenticated.identity, envelope, &authenticated.request_id)
        .await
        .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;

    let metrics = &state.metrics;
    if result.duplicate {
        metrics
            .events_duplicate
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else {
        metrics
            .events_ingested
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if result.outcome.assessment_created {
            metrics
                .assessments_created
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if result.outcome.incident_created {
            metrics
                .incidents_opened
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if result.outcome.incident_updated {
            metrics
                .incidents_updated
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if result.outcome.notification_created {
            metrics
                .notifications_created
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(result, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn incidents(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Response> {
    let status = match query.status.as_deref() {
        None => None,
        Some(value) => Some(
            IncidentStatus::parse(value)
                .map_err(|error| ApiError::from_domain(error, &authenticated.request_id))?,
        ),
    };
    let rows = list_incidents(
        state.store.clone(),
        authenticated.identity.tenant_id,
        status,
        query.limit,
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(rows, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn transition(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let incident_id = parse_path::<IncidentId>(&raw_id, &authenticated.request_id)?;
    let request: TransitionBody = parse_body(body, &authenticated.request_id)?;
    let status = IncidentStatus::parse(&request.status)
        .map_err(|error| ApiError::from_domain(error, &authenticated.request_id))?;
    if request.reason.trim().len() < 8 {
        return Err(ApiError::bad_request(
            "transition reason must be at least 8 characters",
            &authenticated.request_id,
        ));
    }
    let item = transition_incident(
        state.store.clone(),
        authenticated.identity.tenant_id,
        incident_id,
        status,
        request.reason.trim(),
        state.clock.now(),
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(item, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn notifications(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Response> {
    let rows = list_notifications(
        state.store.clone(),
        authenticated.identity.tenant_id,
        query.limit,
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(rows, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn acknowledge(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Path(raw_id): Path<String>,
) -> ApiResult<Response> {
    let notification_id = parse_path::<NotificationId>(&raw_id, &authenticated.request_id)?;
    let item = acknowledge_notification(
        state.store.clone(),
        authenticated.identity.tenant_id,
        notification_id,
        state.clock.now(),
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    let body = AcknowledgeNotification {
        acknowledged: true,
        notification_id: item.notification_id,
    };
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(body, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn audit(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Response> {
    let rows = list_audit(
        state.store.clone(),
        authenticated.identity.tenant_id,
        query.limit,
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    let mut chronological = rows.clone();
    chronological.reverse();
    sada_audit::verify_chain(&chronological).map_err(|error| {
        tracing::error!(error = %error, "audit chain verification failed");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage.integrity",
            "audit chain failed verification",
            false,
            &authenticated.request_id,
        )
    })?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(rows, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn intelligence(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Response> {
    let rows = list_intelligence(
        state.store.clone(),
        authenticated.identity.tenant_id,
        query.limit,
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(rows, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn add_intelligence(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    body: Bytes,
) -> ApiResult<Response> {
    let record: IntelligenceRecord = parse_body(body, &authenticated.request_id)?;
    if record.tenant_id != authenticated.identity.tenant_id {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            DomainError::Unauthorized("cannot write intelligence for another tenant".to_owned())
                .code(),
            "cannot write intelligence for another tenant",
            false,
            &authenticated.request_id,
        ));
    }
    store_intelligence(state.store.clone(), &record)
        .await
        .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::CREATED,
        Envelope::new(record, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn revoke_intel(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> ApiResult<Response> {
    let id = parse_path::<sada_domain::IntelligenceId>(&raw_id, &authenticated.request_id)?;
    let request: TransitionBody = parse_body(body, &authenticated.request_id)?;
    let item = revoke_intelligence(
        state.store.clone(),
        authenticated.identity.tenant_id,
        id,
        request.reason.trim(),
        state.clock.now(),
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(item, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn add_evidence(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    body: Bytes,
) -> ApiResult<Response> {
    let metadata: EvidenceMetadata = parse_body(body, &authenticated.request_id)?;
    if metadata.tenant_id != authenticated.identity.tenant_id {
        return Err(ApiError::bad_request(
            "cannot register evidence for another tenant",
            &authenticated.request_id,
        ));
    }
    register_evidence(state.store.clone(), &metadata)
        .await
        .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::CREATED,
        Envelope::new(metadata, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn evidence(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    Path(raw_id): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> ApiResult<Response> {
    let id = parse_path::<sada_domain::EvidenceId>(&raw_id, &authenticated.request_id)?;
    let access_scope = query
        .get("access_scope")
        .map(String::as_str)
        .unwrap_or("restricted");
    let item = state
        .store
        .evidence(authenticated.identity.tenant_id, id, access_scope)
        .await
        .map_err(|_| ApiError::storage(&authenticated.request_id))?
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                "resource.not_found",
                "evidence not found",
                false,
                &authenticated.request_id,
            )
        })?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(item, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

pub async fn policy(
    State(state): State<Arc<AppState>>,
    Extension(authenticated): Extension<Authenticated>,
    body: Bytes,
) -> ApiResult<Response> {
    let request: PolicyChangeBody = parse_body(body, &authenticated.request_id)?;
    if !authenticated.identity.has_scope(sada_domain::Scope::Admin)
        && !authenticated
            .identity
            .has_scope(sada_domain::Scope::EventsWrite)
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "auth.forbidden",
            "service identity cannot change policy",
            false,
            &authenticated.request_id,
        ));
    }
    let item = update_policy(
        state.store.clone(),
        authenticated.identity.tenant_id,
        PolicyChange::from(request),
        state.clock.now(),
    )
    .await
    .map_err(|error| ApiError::from_app(error, &authenticated.request_id))?;
    Ok(ok_response(
        StatusCode::OK,
        Envelope::new(item, &authenticated.request_id),
        &authenticated.request_id,
    ))
}

fn parse_path<T: FromStr>(raw: &str, request_id: &str) -> ApiResult<T> {
    raw.parse()
        .map_err(|_| ApiError::bad_request("identifier is not a valid UUID", request_id))
}
