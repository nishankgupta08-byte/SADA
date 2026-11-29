//! Application-level failures with safe public codes.

use sada_domain::{DomainError, RepositoryError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppError {
    Domain(DomainError),
    Storage(RepositoryError),
    /// Optimistic concurrency conflict during incident correlation or commit.
    Conflict(String),
}

impl AppError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Domain(error) => error.code(),
            Self::Storage(error) => error.code(),
            Self::Conflict(_) => "concurrency.conflict",
        }
    }

    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Domain(error) => error.to_string(),
            Self::Storage(error) => error.to_string(),
            Self::Conflict(reason) => format!("concurrent update: {reason}"),
        }
    }

    #[must_use]
    pub fn retryable(&self) -> bool {
        match self {
            Self::Storage(error) => error.retryable(),
            Self::Conflict(_) => true,
            Self::Domain(_) => false,
        }
    }

    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Domain(DomainError::NotFound) | Self::Storage(RepositoryError::NotFound) => 404,
            Self::Domain(DomainError::Unauthorized(_)) => 403,
            Self::Domain(DomainError::Conflict(_)) => 409,
            Self::Domain(DomainError::Policy(_)) => 422,
            Self::Domain(DomainError::Validation(_)) => 400,
            Self::Storage(RepositoryError::Conflict(_)) | Self::Conflict(_) => 409,
            Self::Storage(RepositoryError::Integrity) => 500,
            Self::Storage(RepositoryError::Unavailable) => 503,
        }
    }
}

impl From<DomainError> for AppError {
    fn from(value: DomainError) -> Self {
        Self::Domain(value)
    }
}

impl From<RepositoryError> for AppError {
    fn from(value: RepositoryError) -> Self {
        Self::Storage(value)
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message())
    }
}
