//! Safe public errors. Driver text and request secrets never reach this layer.

use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use sada_application::AppError;
use sada_domain::{DomainError, RepositoryError};
use sada_integrations::{ErrorEnvelope, API_VERSION, HEADER_API_VERSION, HEADER_REQUEST_ID};

pub type ApiResult<T> = Result<T, ApiError>;

/// Error after it has crossed the transport boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub retryable: bool,
    pub request_id: String,
}

impl ApiError {
    #[must_use]
    pub fn new(
        status: StatusCode,
        code: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
            retryable,
            request_id: request_id.into(),
        }
    }

    #[must_use]
    pub fn bad_request(message: impl Into<String>, request_id: &str) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "validation.failed",
            message,
            false,
            request_id,
        )
    }

    #[must_use]
    pub fn from_app(error: AppError, request_id: &str) -> Self {
        Self::new(
            StatusCode::from_u16(error.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            error.code(),
            error.message(),
            error.retryable(),
            request_id,
        )
    }

    #[must_use]
    pub fn from_domain(error: DomainError, request_id: &str) -> Self {
        let status = match error {
            DomainError::NotFound => StatusCode::NOT_FOUND,
            DomainError::Unauthorized(_) => StatusCode::FORBIDDEN,
            DomainError::Conflict(_) => StatusCode::CONFLICT,
            DomainError::Policy(_) => StatusCode::UNPROCESSABLE_ENTITY,
            DomainError::Validation(_) => StatusCode::BAD_REQUEST,
        };
        Self::new(
            status,
            error.code(),
            error.to_string(),
            error.retryable(),
            request_id,
        )
    }

    #[must_use]
    pub fn storage(request_id: &str) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            RepositoryError::Unavailable.code(),
            RepositoryError::Unavailable.to_string(),
            true,
            request_id,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        error_response(
            self.status,
            &self.code,
            &self.message,
            self.retryable,
            &self.request_id,
        )
    }
}

/// Build a response with the common version and request-id headers.
#[must_use]
pub fn with_common_headers(
    mut response: Response,
    request_id: &str,
    retry_after: Option<u64>,
) -> Response {
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(request_id) {
        headers.insert(header_request_id_name(), value);
    }
    if let Ok(value) = HeaderValue::from_str(API_VERSION) {
        headers.insert(header_api_version_name(), value);
    }
    if let Some(seconds) = retry_after {
        if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
            headers.insert(header::RETRY_AFTER, value);
        }
    }
    response
}

fn header_request_id_name() -> HeaderName {
    static NAME: std::sync::OnceLock<HeaderName> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        HeaderName::from_bytes(HEADER_REQUEST_ID.as_bytes()).expect("valid header name")
    })
    .clone()
}

fn header_api_version_name() -> HeaderName {
    static NAME: std::sync::OnceLock<HeaderName> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        HeaderName::from_bytes(HEADER_API_VERSION.as_bytes()).expect("valid header name")
    })
    .clone()
}

/// Serialize a successful body with the standard envelope headers.
#[must_use]
pub fn ok_response<T: serde::Serialize>(status: StatusCode, body: T, request_id: &str) -> Response {
    let mut response = (status, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response
            .headers_mut()
            .insert(header_request_id_name(), value);
    }
    if let Ok(value) = HeaderValue::from_str(API_VERSION) {
        response
            .headers_mut()
            .insert(header_api_version_name(), value);
    }
    response
}

/// Serialize an error using the stable public envelope.
#[must_use]
pub fn error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    retryable: bool,
    request_id: &str,
) -> Response {
    let envelope = ErrorEnvelope::new(code, message, retryable, request_id);
    let mut response = (status, Json(envelope)).into_response();
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response
            .headers_mut()
            .insert(header_request_id_name(), value);
    }
    if let Ok(value) = HeaderValue::from_str(API_VERSION) {
        response
            .headers_mut()
            .insert(header_api_version_name(), value);
    }
    response
}
