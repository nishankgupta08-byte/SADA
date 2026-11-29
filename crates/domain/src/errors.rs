use thiserror::Error;

/// Domain-level failure. Codes are safe to expose through the API.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("validation failed: {0}")]
    Validation(String),
    #[error("resource not found")]
    NotFound,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("policy rejected the request: {0}")]
    Policy(String),
}

impl DomainError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "validation.failed",
            Self::NotFound => "resource.not_found",
            Self::Conflict(_) => "idempotency.conflict",
            Self::Unauthorized(_) => "auth.forbidden",
            Self::Policy(_) => "policy.rejected",
        }
    }

    #[must_use]
    pub fn retryable(&self) -> bool {
        false
    }
}

/// Storage-level failure contract shared by repository ports.
///
/// Deliberately coarse: callers may distinguish "retry later" from "the data is
/// inconsistent", but never see driver text, SQL, or connection strings.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepositoryError {
    #[error("storage is temporarily unavailable")]
    Unavailable,
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("record not found")]
    NotFound,
    #[error("stored data failed an integrity check")]
    Integrity,
}

impl RepositoryError {
    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(self, Self::Unavailable)
    }

    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable => "storage.unavailable",
            Self::Conflict(_) => "storage.conflict",
            Self::NotFound => "resource.not_found",
            Self::Integrity => "storage.integrity",
        }
    }
}
