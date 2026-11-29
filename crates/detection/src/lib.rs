//! Deterministic detection rules.
//!
//! Every detector is a pure function of (event, policy). No network, no clock,
//! no randomness — so a stored assessment can be replayed against the policy
//! version named in its output.
//!
//! These rules are triage leads. A finding is a reason to look, never a verdict
//! and never an authorization to act.

use sada_domain::{
    AdminActionPayload, Confidence, EventPayload, JoinBurstPayload, MassMentionPayload, RiskFactor,
    SecurityEvent, Severity, TenantPolicy,
};

/// Stable rule identity. Changing the semantics of a rule requires a new id or
/// a version bump, because stored assessments cite it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleRef {
    pub id: &'static str,
    pub version: &'static str,
}

/// One matched rule with its explainable contribution.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub rule: RuleRef,
    pub proposition: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub factors: Vec<RiskFactor>,
    pub summary: String,
    /// How far past the configured threshold the observation went, in percent.
    /// `0` when the rule matched at exactly the threshold.
    pub excess_percent: u32,
}

impl Finding {
    /// The dedup scope for incident correlation. Deliberately excludes the
    /// event id so repeated observations of the same behaviour group together.
    #[must_use]
    pub fn dedup_key(&self, event: &SecurityEvent) -> String {
        let subject = event
            .subject_user_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "guild".to_owned());
        format!("{}:{}:{}", event.guild_id, self.rule.id, subject)
    }
}

/// A detection rule over one event type.
pub trait Detector: Send + Sync {
    fn rule(&self) -> RuleRef;

    /// `None` when the rule does not match. Matching does not imply malice.
    fn evaluate(&self, event: &SecurityEvent, policy: &TenantPolicy) -> Option<Finding>;
}

/// Percentage by which `observed` exceeds `threshold`, saturating at 10_000.
#[must_use]
pub fn excess_percent(observed: u32, threshold: u32) -> u32 {
    if threshold == 0 || observed <= threshold {
        return 0;
    }
    let excess = u64::from(observed - threshold) * 100 / u64::from(threshold);
    u32::try_from(excess.min(10_000)).unwrap_or(10_000)
}

/// Mass mention / role abuse: mention volume inside a short window.
#[derive(Debug, Default, Clone, Copy)]
pub struct MassMentionDetector;

impl MassMentionDetector {
    pub const RULE: RuleRef = RuleRef {
        id: "mass_mention.volume",
        version: "1",
    };
}

impl Detector for MassMentionDetector {
    fn rule(&self) -> RuleRef {
        Self::RULE
    }

    fn evaluate(&self, event: &SecurityEvent, policy: &TenantPolicy) -> Option<Finding> {
        let EventPayload::MassMention(MassMentionPayload {
            message_count,
            mention_count,
            unique_channel_count,
            window_seconds,
        }) = &event.payload
        else {
            return None;
        };

        if *window_seconds > policy.mass_mention_window_seconds {
            return None;
        }
        if *mention_count < policy.mass_mention_threshold {
            return None;
        }

        let excess = excess_percent(*mention_count, policy.mass_mention_threshold);
        let mentions_per_message = mention_count.checked_div(*message_count).unwrap_or(0);

        // Severity starts at the policy's implied tier and rises with excess.
        let severity = if excess >= 200 {
            Severity::Critical
        } else if excess >= 100 {
            Severity::High
        } else if excess >= 25 {
            Severity::Medium
        } else {
            Severity::Low
        };

        // Confidence reflects observation quality, not suspicion level.
        let confidence = match (event.evidence_status, *unique_channel_count) {
            (sada_domain::EvidenceStatus::Verified, channels) if channels >= 2 => Confidence::High,
            (sada_domain::EvidenceStatus::Verified, _) => Confidence::Medium,
            (sada_domain::EvidenceStatus::Reviewed, _) => Confidence::High,
            _ => Confidence::Low,
        };

        let factors = vec![
            RiskFactor::new(
                "mention_volume",
                format!(
                    "mentions exceeded the tenant threshold of {} in {}s",
                    policy.mass_mention_threshold, policy.mass_mention_window_seconds
                ),
                i32::from(Severity::High.weight()),
                mention_count.to_string(),
            ),
            RiskFactor::new(
                "mentions_per_message",
                "mentions per message in the observed window",
                10,
                mentions_per_message.to_string(),
            ),
            RiskFactor::new(
                "channel_spread",
                "distinct channels the burst appeared in",
                5,
                unique_channel_count.to_string(),
            ),
        ];

        Some(Finding {
            rule: Self::RULE,
            proposition: format!(
                "guild {} produced {mention_count} mentions across {unique_channel_count} channel(s) in {window_seconds}s",
                event.guild_id
            ),
            severity,
            confidence,
            factors,
            summary: "Sustained high-volume mentioning consistent with mention abuse or a spam wave.".to_owned(),
            excess_percent: excess,
        })
    }
}

/// Coordinated join burst: volume plus new-account share.
#[derive(Debug, Default, Clone, Copy)]
pub struct JoinBurstDetector;

impl JoinBurstDetector {
    pub const RULE: RuleRef = RuleRef {
        id: "join_burst.volume",
        version: "1",
    };
}

impl Detector for JoinBurstDetector {
    fn rule(&self) -> RuleRef {
        Self::RULE
    }

    fn evaluate(&self, event: &SecurityEvent, policy: &TenantPolicy) -> Option<Finding> {
        let EventPayload::JoinBurst(JoinBurstPayload {
            join_count,
            new_account_count,
            window_seconds,
        }) = &event.payload
        else {
            return None;
        };

        if *window_seconds > policy.join_burst_window_seconds {
            return None;
        }
        if *join_count < policy.join_burst_threshold {
            return None;
        }

        let excess = excess_percent(*join_count, policy.join_burst_threshold);
        let new_account_percent = (*new_account_count * 100)
            .checked_div(*join_count)
            .unwrap_or(0);

        // A burst of established accounts can be an invite going public; a
        // burst dominated by fresh accounts is the stronger raid signal.
        let severity = match (excess, new_account_percent) {
            (e, n) if e >= 200 || n >= 80 => Severity::Critical,
            (e, n) if e >= 100 || n >= 50 => Severity::High,
            (e, _) if e >= 25 => Severity::Medium,
            _ => Severity::Low,
        };

        let confidence = match event.evidence_status {
            sada_domain::EvidenceStatus::Verified => Confidence::High,
            sada_domain::EvidenceStatus::Reviewed => Confidence::High,
            _ => Confidence::Low,
        };

        let factors = vec![
            RiskFactor::new(
                "join_volume",
                format!(
                    "joins exceeded the tenant threshold of {} in {}s",
                    policy.join_burst_threshold, policy.join_burst_window_seconds
                ),
                i32::from(Severity::High.weight()),
                join_count.to_string(),
            ),
            RiskFactor::new(
                "new_account_share",
                "percentage of joins from accounts created recently",
                25,
                format!("{new_account_percent}%"),
            ),
        ];

        Some(Finding {
            rule: Self::RULE,
            proposition: format!(
                "guild {} received {join_count} joins in {window_seconds}s, {new_account_count} from new accounts",
                event.guild_id
            ),
            severity,
            confidence,
            factors,
            summary: "Join volume above threshold; new-account share raises raid likelihood.".to_owned(),
            excess_percent: excess,
        })
    }
}

/// Destructive administrative action volume.
#[derive(Debug, Default, Clone, Copy)]
pub struct AdminActionDetector;

impl AdminActionDetector {
    pub const RULE: RuleRef = RuleRef {
        id: "admin_action.destructive_volume",
        version: "1",
    };
}

impl Detector for AdminActionDetector {
    fn rule(&self) -> RuleRef {
        Self::RULE
    }

    fn evaluate(&self, event: &SecurityEvent, policy: &TenantPolicy) -> Option<Finding> {
        let EventPayload::AdminAction(AdminActionPayload {
            action,
            action_count,
            window_seconds,
        }) = &event.payload
        else {
            return None;
        };

        if !action.is_destructive() {
            return None;
        }
        if *window_seconds > policy.admin_action_window_seconds {
            return None;
        }
        if *action_count < policy.admin_action_threshold {
            return None;
        }

        let excess = excess_percent(*action_count, policy.admin_action_threshold);
        let severity = if excess >= 200 {
            Severity::Critical
        } else if excess >= 100 {
            Severity::High
        } else if excess >= 25 {
            Severity::Medium
        } else {
            Severity::Low
        };

        // Without an actor identity the action cannot be attributed, so the
        // finding stays low confidence no matter how loud the volume is.
        let confidence = if event.actor_user_id.is_some() {
            Confidence::Medium
        } else {
            Confidence::Low
        };

        let mut factors = vec![RiskFactor::new(
            "destructive_action_volume",
            format!(
                "{} actions exceeded the tenant threshold of {} in {}s",
                action.as_str(),
                policy.admin_action_threshold,
                policy.admin_action_window_seconds
            ),
            i32::from(Severity::High.weight()),
            action_count.to_string(),
        )];
        factors.push(RiskFactor::new(
            "actor_attribution",
            "whether the acting administrator is identified",
            if event.actor_user_id.is_some() {
                10
            } else {
                -10
            },
            if event.actor_user_id.is_some() {
                "attributed"
            } else {
                "unattributed"
            },
        ));

        Some(Finding {
            rule: Self::RULE,
            proposition: format!(
                "guild {} recorded {action_count} '{}' actions in {window_seconds}s",
                event.guild_id,
                action.as_str()
            ),
            severity,
            confidence,
            factors,
            summary: "Rapid destructive administration. Could be legitimate cleanup or a compromised account; requires human review.".to_owned(),
            excess_percent: excess,
        })
    }
}

/// Runs every registered rule and returns the matches in registration order.
#[derive(Default)]
pub struct DetectorRegistry {
    detectors: Vec<Box<dyn Detector>>,
}

impl DetectorRegistry {
    #[must_use]
    pub fn with_default_rules() -> Self {
        let mut registry = Self::default();
        registry.register(MassMentionDetector);
        registry.register(JoinBurstDetector);
        registry.register(AdminActionDetector);
        registry
    }

    pub fn register<D: Detector + 'static>(&mut self, detector: D) {
        self.detectors.push(Box::new(detector));
    }

    #[must_use]
    pub fn rules(&self) -> Vec<RuleRef> {
        self.detectors.iter().map(|d| d.rule()).collect()
    }

    #[must_use]
    pub fn evaluate(&self, event: &SecurityEvent, policy: &TenantPolicy) -> Vec<Finding> {
        self.detectors
            .iter()
            .filter_map(|detector| detector.evaluate(event, policy))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sada_domain::{
        EventId, EventType, EvidenceStatus, GuildId, InstallationId, TenantId, UserId,
    };
    use time::OffsetDateTime;

    fn policy() -> TenantPolicy {
        TenantPolicy::defaults_for(TenantId::new(), OffsetDateTime::now_utc())
    }

    fn event(payload: EventPayload) -> SecurityEvent {
        let now = OffsetDateTime::now_utc();
        SecurityEvent {
            event_id: EventId::new(),
            tenant_id: TenantId::new(),
            installation_id: InstallationId::new(),
            guild_id: GuildId(77),
            event_type: payload.event_type(),
            occurred_at: now,
            observed_at: now,
            received_at: now,
            subject_user_id: Some(UserId(555)),
            actor_user_id: None,
            payload,
            source_component: "zyrix.test".to_owned(),
            consent_version: "consent-1".to_owned(),
            idempotency_key: "key-000001".to_owned(),
            body_hash: "a".repeat(64),
            evidence_status: EvidenceStatus::Verified,
            verification_method: "gateway".to_owned(),
        }
    }

    #[test]
    fn mass_mention_below_threshold_does_not_match() {
        let detector = MassMentionDetector;
        let item = event(EventPayload::MassMention(MassMentionPayload {
            message_count: 4,
            mention_count: 3,
            unique_channel_count: 1,
            window_seconds: 30,
        }));
        assert!(detector.evaluate(&item, &policy()).is_none());
    }

    #[test]
    fn mass_mention_at_threshold_matches_low_severity() {
        let detector = MassMentionDetector;
        let item = event(EventPayload::MassMention(MassMentionPayload {
            message_count: 5,
            mention_count: 10,
            unique_channel_count: 1,
            window_seconds: 30,
        }));
        let finding = detector.evaluate(&item, &policy()).expect("matches");
        assert_eq!(finding.severity, Severity::Low);
        assert_eq!(finding.excess_percent, 0);
    }

    #[test]
    fn mass_mention_far_above_threshold_escalates() {
        let detector = MassMentionDetector;
        let item = event(EventPayload::MassMention(MassMentionPayload {
            message_count: 20,
            mention_count: 120,
            unique_channel_count: 4,
            window_seconds: 30,
        }));
        let finding = detector.evaluate(&item, &policy()).expect("matches");
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.confidence, Confidence::High);
        assert!(finding.excess_percent >= 200);
    }

    #[test]
    fn wide_window_is_not_matched_against_a_tighter_policy() {
        let detector = MassMentionDetector;
        let item = event(EventPayload::MassMention(MassMentionPayload {
            message_count: 40,
            mention_count: 400,
            unique_channel_count: 4,
            window_seconds: 3600,
        }));
        assert!(detector.evaluate(&item, &policy()).is_none());
    }

    #[test]
    fn join_burst_with_new_accounts_is_critical() {
        let detector = JoinBurstDetector;
        let item = event(EventPayload::JoinBurst(JoinBurstPayload {
            join_count: 60,
            new_account_count: 55,
            window_seconds: 60,
        }));
        let finding = detector.evaluate(&item, &policy()).expect("matches");
        assert_eq!(finding.severity, Severity::Critical);
    }

    #[test]
    fn admin_action_outside_the_policy_window_is_ignored() {
        let detector = AdminActionDetector;
        let item = event(EventPayload::AdminAction(AdminActionPayload {
            action: sada_domain::AdminActionKind::Ban,
            action_count: 100,
            window_seconds: 86_400,
        }));
        assert!(detector.evaluate(&item, &policy()).is_none());
    }

    #[test]
    fn every_domain_admin_action_is_destructive() {
        use sada_domain::AdminActionKind;
        for action in [
            AdminActionKind::Ban,
            AdminActionKind::Kick,
            AdminActionKind::ChannelDelete,
            AdminActionKind::RoleDelete,
            AdminActionKind::WebhookCreate,
            AdminActionKind::PermissionChange,
        ] {
            assert!(action.is_destructive(), "{action:?} must be destructive");
        }
    }

    #[test]
    fn unattributed_admin_action_stays_low_confidence() {
        let detector = AdminActionDetector;
        let item = event(EventPayload::AdminAction(AdminActionPayload {
            action: sada_domain::AdminActionKind::ChannelDelete,
            action_count: 50,
            window_seconds: 60,
        }));
        let finding = detector.evaluate(&item, &policy()).expect("matches");
        assert_eq!(finding.confidence, Confidence::Low);
    }

    #[test]
    fn registry_only_runs_matching_event_type() {
        let registry = DetectorRegistry::with_default_rules();
        let item = event(EventPayload::JoinBurst(JoinBurstPayload {
            join_count: 60,
            new_account_count: 30,
            window_seconds: 60,
        }));
        let findings = registry.evaluate(&item, &policy());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule.id, JoinBurstDetector::RULE.id);
    }

    #[test]
    fn dedup_key_groups_by_guild_rule_and_subject() {
        let registry = DetectorRegistry::with_default_rules();
        let item = event(EventPayload::JoinBurst(JoinBurstPayload {
            join_count: 60,
            new_account_count: 30,
            window_seconds: 60,
        }));
        let findings = registry.evaluate(&item, &policy());
        assert_eq!(findings[0].dedup_key(&item), "77:join_burst.volume:555");
    }

    #[test]
    fn excess_percent_is_bounded() {
        assert_eq!(excess_percent(10, 10), 0);
        assert_eq!(excess_percent(20, 10), 100);
        assert_eq!(excess_percent(u32::MAX, 1), 10_000);
        assert_eq!(excess_percent(5, 0), 0);
    }

    #[test]
    fn event_type_constant_matches() {
        assert_eq!(EventType::MassMention.as_str(), "message.mass_mention");
    }
}
