use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::values::ids::{IncidentId, NotificationId, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStatus {
    #[default]
    Pending,
    Acknowledged,
}

impl NotificationStatus {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Acknowledged => "acknowledged",
        }
    }

    #[must_use]
    pub fn is_pending(self) -> bool {
        matches!(self, Self::Pending)
    }
}

/// Notification for the integrated bot to poll and acknowledge. Delivery is
/// at-least-once; the stable ID makes acknowledgement idempotent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityNotification {
    pub notification_id: NotificationId,
    pub tenant_id: TenantId,
    pub incident_id: IncidentId,
    pub status: NotificationStatus,
    pub title: String,
    pub body: String,
    pub created_at: OffsetDateTime,
    pub acknowledged_at: Option<OffsetDateTime>,
}
