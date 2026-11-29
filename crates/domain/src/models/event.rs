use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::{
    errors::DomainError,
    values::evidence_status::EvidenceStatus,
    values::ids::{EventId, GuildId, InstallationId, TenantId, UserId},
};

/// Maximum accepted event payload counts. Larger values are rejected, not
/// clamped, so an integration cannot smuggle unbounded numbers into scoring.
pub const MAX_PAYLOAD_COUNT: u32 = 1_000_000;
pub const MAX_WINDOW_SECONDS: u32 = 86_400;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 200;
pub const MIN_IDEMPOTENCY_KEY_LEN: usize = 8;
pub const MAX_SOURCE_FIELD_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventType {
    #[serde(rename = "message.mass_mention")]
    MassMention,
    #[serde(rename = "member.join_burst")]
    JoinBurst,
    #[serde(rename = "admin.action")]
    AdminAction,
}

impl EventType {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MassMention => "message.mass_mention",
            Self::JoinBurst => "member.join_burst",
            Self::AdminAction => "admin.action",
        }
    }

    pub fn parse(value: &str) -> Result<Self, DomainError> {
        match value {
            "message.mass_mention" => Ok(Self::MassMention),
            "member.join_burst" => Ok(Self::JoinBurst),
            "admin.action" => Ok(Self::AdminAction),
            other => Err(DomainError::Validation(format!(
                "unsupported event_type: {other}"
            ))),
        }
    }

    #[must_use]
    pub fn payload_kind(self) -> &'static str {
        match self {
            Self::MassMention => "mass_mention",
            Self::JoinBurst => "join_burst",
            Self::AdminAction => "admin_action",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminActionKind {
    Ban,
    Kick,
    ChannelDelete,
    RoleDelete,
    WebhookCreate,
    PermissionChange,
}

impl AdminActionKind {
    #[must_use]
    pub fn is_destructive(self) -> bool {
        matches!(
            self,
            Self::Ban
                | Self::Kick
                | Self::ChannelDelete
                | Self::RoleDelete
                | Self::WebhookCreate
                | Self::PermissionChange
        )
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ban => "ban",
            Self::Kick => "kick",
            Self::ChannelDelete => "channel_delete",
            Self::RoleDelete => "role_delete",
            Self::WebhookCreate => "webhook_create",
            Self::PermissionChange => "permission_change",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MassMentionPayload {
    pub message_count: u32,
    pub mention_count: u32,
    pub unique_channel_count: u32,
    pub window_seconds: u32,
}

impl MassMentionPayload {
    fn validate(&self) -> Result<(), DomainError> {
        validate_count("message_count", self.message_count)?;
        validate_count("mention_count", self.mention_count)?;
        validate_count("unique_channel_count", self.unique_channel_count)?;
        validate_window(self.window_seconds)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinBurstPayload {
    pub join_count: u32,
    pub new_account_count: u32,
    pub window_seconds: u32,
}

impl JoinBurstPayload {
    fn validate(&self) -> Result<(), DomainError> {
        validate_count("join_count", self.join_count)?;
        validate_count("new_account_count", self.new_account_count)?;
        if self.new_account_count > self.join_count {
            return Err(DomainError::Validation(
                "new_account_count cannot exceed join_count".to_owned(),
            ));
        }
        validate_window(self.window_seconds)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminActionPayload {
    pub action: AdminActionKind,
    pub action_count: u32,
    pub window_seconds: u32,
}

impl AdminActionPayload {
    fn validate(&self) -> Result<(), DomainError> {
        validate_count("action_count", self.action_count)?;
        validate_window(self.window_seconds)
    }
}

fn validate_count(field: &str, value: u32) -> Result<(), DomainError> {
    if value == 0 || value > MAX_PAYLOAD_COUNT {
        return Err(DomainError::Validation(format!(
            "{field} must be between 1 and {MAX_PAYLOAD_COUNT}"
        )));
    }
    Ok(())
}

fn validate_window(value: u32) -> Result<(), DomainError> {
    if value == 0 || value > MAX_WINDOW_SECONDS {
        return Err(DomainError::Validation(format!(
            "window_seconds must be between 1 and {MAX_WINDOW_SECONDS}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventPayload {
    MassMention(MassMentionPayload),
    JoinBurst(JoinBurstPayload),
    AdminAction(AdminActionPayload),
}

impl EventPayload {
    pub fn from_value(
        event_type: EventType,
        value: serde_json::Value,
    ) -> Result<Self, DomainError> {
        let payload =
            match event_type {
                EventType::MassMention => serde_json::from_value(value)
                    .map(Self::MassMention)
                    .map_err(|error| {
                        DomainError::Validation(format!("invalid mass mention payload: {error}"))
                    })?,
                EventType::JoinBurst => serde_json::from_value(value)
                    .map(Self::JoinBurst)
                    .map_err(|error| {
                        DomainError::Validation(format!("invalid join burst payload: {error}"))
                    })?,
                EventType::AdminAction => serde_json::from_value(value)
                    .map(Self::AdminAction)
                    .map_err(|error| {
                        DomainError::Validation(format!("invalid admin action payload: {error}"))
                    })?,
            };
        payload.validate()?;
        Ok(payload)
    }

    #[must_use]
    pub fn event_type(&self) -> EventType {
        match self {
            Self::MassMention(_) => EventType::MassMention,
            Self::JoinBurst(_) => EventType::JoinBurst,
            Self::AdminAction(_) => EventType::AdminAction,
        }
    }

    fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::MassMention(payload) => payload.validate(),
            Self::JoinBurst(payload) => payload.validate(),
            Self::AdminAction(payload) => payload.validate(),
        }
    }
}

/// A validated security observation from an authenticated installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub event_id: EventId,
    pub tenant_id: TenantId,
    pub installation_id: InstallationId,
    pub guild_id: GuildId,
    pub event_type: EventType,
    pub occurred_at: OffsetDateTime,
    pub observed_at: OffsetDateTime,
    pub received_at: OffsetDateTime,
    pub subject_user_id: Option<UserId>,
    pub actor_user_id: Option<UserId>,
    pub payload: EventPayload,
    pub source_component: String,
    pub consent_version: String,
    pub idempotency_key: String,
    pub body_hash: String,
    pub evidence_status: EvidenceStatus,
    pub verification_method: String,
}

impl SecurityEvent {
    /// Validate invariants that do not require the database.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.event_type != self.payload.event_type() {
            return Err(DomainError::Validation(
                "event_type does not match the payload kind".to_owned(),
            ));
        }
        self.payload.validate()?;
        validate_text("source_component", &self.source_component)?;
        validate_text("consent_version", &self.consent_version)?;
        validate_text("verification_method", &self.verification_method)?;
        validate_idempotency_key(&self.idempotency_key)?;

        if self.body_hash.len() != 64 || !self.body_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(DomainError::Validation(
                "body_hash must be a lowercase SHA-256 hex digest".to_owned(),
            ));
        }

        let max_future = self.received_at + Duration::minutes(5);
        if self.occurred_at > max_future {
            return Err(DomainError::Validation(
                "occurred_at is too far in the future".to_owned(),
            ));
        }
        if self.observed_at > max_future {
            return Err(DomainError::Validation(
                "observed_at is too far in the future".to_owned(),
            ));
        }
        if self.observed_at < self.occurred_at - Duration::hours(1) {
            return Err(DomainError::Validation(
                "observed_at precedes occurred_at by more than one hour".to_owned(),
            ));
        }
        Ok(())
    }
}

fn validate_text(field: &str, value: &str) -> Result<(), DomainError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Validation(format!("{field} cannot be empty")));
    }
    if value.len() > MAX_SOURCE_FIELD_LEN {
        return Err(DomainError::Validation(format!(
            "{field} exceeds {MAX_SOURCE_FIELD_LEN} characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(DomainError::Validation(format!(
            "{field} contains control characters"
        )));
    }
    Ok(())
}

fn validate_idempotency_key(value: &str) -> Result<(), DomainError> {
    let length = value.len();
    if !(MIN_IDEMPOTENCY_KEY_LEN..=MAX_IDEMPOTENCY_KEY_LEN).contains(&length) {
        return Err(DomainError::Validation(format!(
            "idempotency_key must be between {MIN_IDEMPOTENCY_KEY_LEN} and {MAX_IDEMPOTENCY_KEY_LEN} characters"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(DomainError::Validation(
            "idempotency_key contains unsupported characters".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::values::ids::EventId;

    fn event(payload: EventPayload) -> SecurityEvent {
        let now = OffsetDateTime::now_utc();
        SecurityEvent {
            event_id: EventId::new(),
            tenant_id: TenantId::new(),
            installation_id: InstallationId::new(),
            guild_id: GuildId(42),
            event_type: payload.event_type(),
            occurred_at: now,
            observed_at: now,
            received_at: now,
            subject_user_id: None,
            actor_user_id: None,
            payload,
            source_component: "zyrix.test".to_owned(),
            consent_version: "consent-1".to_owned(),
            idempotency_key: "test-key-0001".to_owned(),
            body_hash: "0".repeat(64),
            evidence_status: EvidenceStatus::Verified,
            verification_method: "test".to_owned(),
        }
    }

    #[test]
    fn payload_kind_must_match_event_type() {
        let mut item = event(EventPayload::JoinBurst(JoinBurstPayload {
            join_count: 10,
            new_account_count: 4,
            window_seconds: 60,
        }));
        item.event_type = EventType::MassMention;
        assert!(item.validate().is_err());
    }

    #[test]
    fn new_account_count_cannot_exceed_joins() {
        let payload = EventPayload::JoinBurst(JoinBurstPayload {
            join_count: 3,
            new_account_count: 4,
            window_seconds: 60,
        });
        assert!(payload.validate().is_err());
    }

    #[test]
    fn future_events_are_rejected() {
        let mut item = event(EventPayload::MassMention(MassMentionPayload {
            message_count: 10,
            mention_count: 30,
            unique_channel_count: 2,
            window_seconds: 30,
        }));
        item.occurred_at = item.received_at + Duration::minutes(10);
        assert!(item.validate().is_err());
    }

    #[test]
    fn valid_event_passes() {
        let item = event(EventPayload::MassMention(MassMentionPayload {
            message_count: 10,
            mention_count: 30,
            unique_channel_count: 2,
            window_seconds: 30,
        }));
        assert!(item.validate().is_ok());
    }
}
