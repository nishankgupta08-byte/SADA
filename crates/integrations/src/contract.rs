//! Versioned adapter-facing shapes.

use sada_application::IngestResult;
use sada_domain::{NotificationId, SecurityNotification};
use serde::{Deserialize, Serialize};

/// Current public API version. Breaking changes require a new path prefix.
pub const API_VERSION: &str = "v1";
pub const HEADER_API_VERSION: &str = "x-sada-api-version";
pub const HEADER_REQUEST_ID: &str = "x-request-id";
pub const HEADER_KEY_ID: &str = "x-sada-key-id";
pub const HEADER_TIMESTAMP: &str = "x-sada-timestamp";
pub const HEADER_SIGNATURE: &str = "x-sada-signature";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub data: T,
    pub request_id: String,
    pub api_version: String,
}

impl<T> Envelope<T> {
    #[must_use]
    pub fn new(data: T, request_id: impl Into<String>) -> Self {
        Self {
            data,
            request_id: request_id.into(),
            api_version: API_VERSION.to_owned(),
        }
    }
}

pub type IngestResponse = Envelope<IngestResult>;
pub type NotificationResponse = Envelope<SecurityNotification>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcknowledgeNotification {
    pub acknowledged: bool,
    pub notification_id: NotificationId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
    pub request_id: String,
    pub api_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

impl ErrorEnvelope {
    #[must_use]
    pub fn new(
        code: impl Into<String>,
        message: impl Into<String>,
        retryable: bool,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            error: ErrorBody {
                code: code.into(),
                message: message.into(),
                retryable,
            },
            request_id: request_id.into(),
            api_version: API_VERSION.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_envelope_never_carries_a_secret_field() {
        let value = serde_json::to_value(ErrorEnvelope::new("auth.failed", "no", false, "r1"))
            .expect("serializes");
        let text = value.to_string();
        assert!(!text.contains("token"));
        assert!(!text.contains("secret"));
        assert_eq!(value["api_version"], API_VERSION);
    }
}
