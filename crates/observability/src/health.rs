//! Health reporting independent of any particular transport.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Up,
    Down,
}

impl HealthStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHealth {
    pub name: String,
    pub status: HealthStatus,
    pub detail: String,
}

impl ComponentHealth {
    #[must_use]
    pub fn up(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Up,
            detail: detail.into(),
        }
    }

    #[must_use]
    pub fn down(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: HealthStatus::Down,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub status: HealthStatus,
    pub service: String,
    pub version: String,
    pub checked_at: OffsetDateTime,
    pub components: Vec<ComponentHealth>,
}

impl HealthReport {
    #[must_use]
    pub fn new(
        version: &str,
        checked_at: OffsetDateTime,
        components: Vec<ComponentHealth>,
    ) -> Self {
        let status = if components
            .iter()
            .all(|component| component.status == HealthStatus::Up)
        {
            HealthStatus::Up
        } else {
            HealthStatus::Down
        };
        Self {
            status,
            service: "sada".to_owned(),
            version: version.to_owned(),
            checked_at,
            components,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_failed_component_fails_the_report() {
        let report = HealthReport::new(
            "0.1.0",
            OffsetDateTime::now_utc(),
            vec![
                ComponentHealth::up("api", "ok"),
                ComponentHealth::down("database", "connection refused"),
            ],
        );
        assert_eq!(report.status, HealthStatus::Down);
    }

    #[test]
    fn all_healthy_components_pass() {
        let report = HealthReport::new(
            "0.1.0",
            OffsetDateTime::now_utc(),
            vec![ComponentHealth::up("database", "ok")],
        );
        assert_eq!(report.status, HealthStatus::Up);
    }
}
