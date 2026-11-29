//! Authentication and coarse authorization middleware.
//!
//! Tenant identity comes only from the stored service identity. The request may
//! supply a key id, but it can never supply a tenant id or a moderation scope.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{OriginalUri, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use sada_domain::{Scope, ServiceIdentity};
use sada_security::{parse_authorization, verify_secret, AuthError, PresentedKey};
use uuid::Uuid;

use crate::error::{error_response, with_common_headers};
use crate::state::AppState;

const MAX_REQUEST_ID_LEN: usize = 128;

/// Principal attached by the authentication middleware.
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub identity: ServiceIdentity,
    pub request_id: String,
}

/// Count every request, including health checks and rejected calls.
pub async fn count_requests(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let _guard = state.metrics.track_in_flight();
    state
        .metrics
        .http_requests
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    next.run(request).await
}

/// Authenticate the caller and require one scope for the route.
pub async fn authenticate(
    State((state, required_scope)): State<(Arc<AppState>, Scope)>,
    request: Request,
    next: Next,
) -> Response {
    let request_id = request_id_from_headers(request.headers());
    let result = authenticate_inner(&state, required_scope, &request_id, request).await;

    match result {
        Ok(authenticated_request) => next.run(authenticated_request).await,
        Err((error, retry_after)) => {
            state
                .metrics
                .http_rejections
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if error == AuthError::RateLimited {
                state
                    .metrics
                    .rate_limited
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                state
                    .metrics
                    .auth_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let status = StatusCode::from_u16(error.http_status())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            let response = error_response(
                status,
                error.code(),
                public_message(&error),
                error.retryable(),
                &request_id,
            );
            with_common_headers(response, &request_id, retry_after)
        }
    }
}

async fn authenticate_inner(
    state: &Arc<AppState>,
    required_scope: Scope,
    request_id: &str,
    request: Request,
) -> Result<Request, (AuthError, Option<u64>)> {
    let (parts, body) = request.into_parts();
    // Nested routers see a stripped URI. Signatures must bind to the path the
    // client actually called, so prefer the original URI recorded by `nest`.
    let signature_path = parts
        .extensions
        .get::<OriginalUri>()
        .map(|original| original.0.path().to_owned())
        .unwrap_or_else(|| parts.uri.path().to_owned());
    if let Some(length) = content_length(&parts.headers) {
        if length > state.max_body_bytes {
            return Err((AuthError::Malformed, None));
        }
    }
    let bytes = to_bytes(body, state.max_body_bytes)
        .await
        .map_err(|_| (AuthError::Malformed, None))?;

    let signature_key_id = header_string(&parts.headers, "x-sada-key-id");
    let signature_timestamp = header_string(&parts.headers, "x-sada-timestamp");
    let signature_value = header_string(&parts.headers, "x-sada-signature");
    let signature_present =
        signature_key_id.is_some() || signature_timestamp.is_some() || signature_value.is_some();
    let authorization = header_string(&parts.headers, header::AUTHORIZATION.as_str());

    let signature_inputs = if signature_present {
        let key_id = signature_key_id
            .clone()
            .ok_or((AuthError::Malformed, None))?;
        let timestamp = signature_timestamp
            .clone()
            .ok_or((AuthError::Malformed, None))?;
        let signature = signature_value
            .clone()
            .ok_or((AuthError::Malformed, None))?;
        if let Some(header) = authorization.as_deref() {
            let bearer = parse_authorization(header).map_err(|error| (error, None))?;
            if bearer.key_id != key_id {
                return Err((AuthError::Malformed, None));
            }
        }
        Some((key_id, timestamp, signature))
    } else {
        None
    };
    let presented = if let Some((key_id, _, _)) = &signature_inputs {
        PresentedKey {
            key_id: key_id.clone(),
            secret: String::new(),
        }
    } else {
        let header = authorization.ok_or((AuthError::Missing, None))?;
        parse_authorization(&header).map_err(|error| (error, None))?
    };

    if presented.key_id.len() > 128 {
        return Err((AuthError::Malformed, None));
    }
    let decision = state
        .rate_limiter
        .check(&presented.key_id, std::time::Instant::now());
    if !decision.allowed {
        return Err((AuthError::RateLimited, Some(decision.retry_after_seconds)));
    }

    let identity = state
        .store
        .identity_by_key_id(&presented.key_id)
        .await
        .map_err(|_| (AuthError::UnknownKeyId, None))?
        .ok_or((AuthError::UnknownKeyId, None))?;

    if let Some((_, timestamp_raw, signature)) = &signature_inputs {
        let timestamp: i64 = timestamp_raw
            .parse()
            .map_err(|_| (AuthError::Malformed, None))?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        sada_security::verify_request_signature_with_skew(
            &identity.secret_hash,
            parts.method.as_str(),
            &signature_path,
            timestamp,
            &bytes,
            signature,
            now,
            state.signature_skew_seconds,
        )
        .map_err(|error| (error, None))?;
    } else if !verify_secret(&presented.secret, &identity.secret_hash) {
        return Err((AuthError::BadSecret, None));
    }

    if !identity.has_scope(required_scope) && !identity.has_scope(Scope::Admin) {
        return Err((AuthError::MissingScope(required_scope.as_str()), None));
    }
    if !identity.status.is_active() {
        return Err((AuthError::Revoked, None));
    }

    if let Err(error) = state
        .store
        .touch_identity(identity.identity_id, state.clock.now())
        .await
    {
        tracing::warn!(
            error = error.code(),
            "could not update identity last_used_at; continuing request"
        );
    }

    let mut parts = parts;
    parts.extensions.insert(Authenticated {
        identity,
        request_id: request_id.to_owned(),
    });
    Ok(Request::from_parts(parts, Body::from(bytes)))
}

fn public_message(error: &AuthError) -> &'static str {
    match error {
        AuthError::Missing | AuthError::Malformed => "authorization header is missing or malformed",
        AuthError::UnknownKeyId | AuthError::BadSecret | AuthError::BadSignature => {
            "authentication failed"
        }
        AuthError::Revoked => "service identity is revoked",
        AuthError::MissingScope(_) => "service identity lacks the required scope",
        AuthError::StaleSignature => "request signature is outside the accepted time window",
        AuthError::RateLimited => "request rate limit exceeded",
    }
}

fn request_id_from_headers(headers: &axum::http::HeaderMap) -> String {
    header_string(headers, "x-request-id")
        .filter(|value| !value.is_empty() && value.len() <= MAX_REQUEST_ID_LEN)
        .unwrap_or_else(|| Uuid::new_v4().to_string())
}

fn header_string(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn content_length(headers: &axum::http::HeaderMap) -> Option<usize> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
}

/// Helper used by handlers that parse a raw body into JSON.
pub fn parse_body<T: serde::de::DeserializeOwned>(
    bytes: Bytes,
    request_id: &str,
) -> Result<T, crate::ApiError> {
    if bytes.is_empty() {
        return Err(crate::ApiError::bad_request(
            "request body must be JSON",
            request_id,
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| crate::ApiError::bad_request("request body is not valid JSON", request_id))
}
