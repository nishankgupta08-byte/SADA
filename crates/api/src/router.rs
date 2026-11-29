//! Route assembly and scope boundaries.

use std::sync::Arc;

use axum::middleware::from_fn_with_state;
use axum::routing::{get, post, put};
use axum::Router;
use sada_domain::Scope;

use crate::auth::{authenticate, count_requests};
use crate::handlers::{
    acknowledge as ack, add_evidence, add_intelligence, audit, evidence, incidents, ingest_event,
    intelligence, live, metrics, notifications, policy, ready, revoke_intel, transition,
};
use crate::state::AppState;

type AppRouter = Router<Arc<AppState>>;

/// Build the full application router.
pub fn build_router(state: Arc<AppState>) -> Router {
    let events = scoped(
        &state,
        Scope::EventsWrite,
        AppRouter::new().route("/events", post(ingest_event)),
    );
    let incident_reads = scoped(
        &state,
        Scope::IncidentsRead,
        AppRouter::new().route("/incidents", get(incidents)),
    );
    let incident_writes = scoped(
        &state,
        Scope::IncidentsWrite,
        AppRouter::new().route("/incidents/{id}/transition", post(transition)),
    );
    let notification_reads = scoped(
        &state,
        Scope::NotificationsRead,
        AppRouter::new().route("/notifications", get(notifications)),
    );
    let notification_acks = scoped(
        &state,
        Scope::NotificationsAck,
        AppRouter::new().route("/notifications/{id}/ack", post(ack)),
    );
    let audit_reads = scoped(
        &state,
        Scope::AuditRead,
        AppRouter::new().route("/audit", get(audit)),
    );
    let intelligence_reads = scoped(
        &state,
        Scope::IntelligenceRead,
        AppRouter::new().route("/intelligence", get(intelligence)),
    );
    let intelligence_writes = scoped(
        &state,
        Scope::IntelligenceWrite,
        AppRouter::new()
            .route("/intelligence", post(add_intelligence))
            .route("/intelligence/{id}/revoke", post(revoke_intel)),
    );
    let evidence_writes = scoped(
        &state,
        Scope::EvidenceWrite,
        AppRouter::new().route("/evidence", post(add_evidence)),
    );
    let evidence_reads = scoped(
        &state,
        Scope::EvidenceRead,
        AppRouter::new().route("/evidence/{id}", get(evidence)),
    );
    let policy_writes = scoped(
        &state,
        Scope::EventsWrite,
        AppRouter::new().route("/policy", put(policy)),
    );

    let api = AppRouter::new()
        .merge(events)
        .merge(incident_reads)
        .merge(incident_writes)
        .merge(notification_reads)
        .merge(notification_acks)
        .merge(audit_reads)
        .merge(intelligence_reads)
        .merge(intelligence_writes)
        .merge(evidence_writes)
        .merge(evidence_reads)
        .merge(policy_writes);

    AppRouter::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
        .route("/metrics", get(metrics))
        .nest("/api/v1", api)
        .layer(from_fn_with_state(state.clone(), count_requests))
        .with_state(state)
}

fn scoped(state: &Arc<AppState>, scope: Scope, router: AppRouter) -> AppRouter {
    router.layer(from_fn_with_state((state.clone(), scope), authenticate))
}
