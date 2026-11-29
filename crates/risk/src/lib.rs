//! Explainable risk scoring.
//!
//! The score is an integer prioritization aid built from named factors. It is
//! explicitly **not** a probability and **not** proof of wrongdoing. Every
//! output names the rules, policy version, and scorer version that produced it
//! so it can be replayed.

use sada_detection::Finding;
use sada_domain::{
    AssessmentId, Confidence, EventId, RiskAssessment, RiskFactor, Severity, TenantId, TenantPolicy,
};
use time::OffsetDateTime;

/// Bump when the arithmetic below changes. Stored assessments cite this value.
pub const SCORER_VERSION: &str = "sada-risk/1";

/// Additional weight per corroborating finding beyond the first.
const CORROBORATION_BONUS: i32 = 8;

/// Maximum score contribution from threshold excess.
const MAX_EXCESS_BONUS: i32 = 20;

/// Reduce a list of findings to one explainable assessment.
///
/// `None` means no rule matched; callers must not fabricate an assessment for
/// a clean event.
#[must_use]
pub fn assess(
    tenant_id: TenantId,
    event_id: EventId,
    policy: &TenantPolicy,
    findings: &[Finding],
    now: OffsetDateTime,
) -> Option<RiskAssessment> {
    let primary = findings.iter().max_by_key(|finding| finding.severity)?;

    let mut score = i32::from(primary.severity.weight());
    score += excess_bonus(primary.excess_percent);
    score += CORROBORATION_BONUS * i32::try_from(findings.len().saturating_sub(1)).unwrap_or(0);

    // A single low-confidence finding is capped: unattributed or unverified
    // observations must not reach the incident threshold on their own.
    if findings
        .iter()
        .all(|finding| finding.confidence == Confidence::Low)
    {
        score = score.min(59);
    }

    let score = u8::try_from(score.clamp(0, 100)).unwrap_or(100);
    let severity = severity_for_score(score);

    let mut factors: Vec<RiskFactor> = Vec::new();
    for finding in findings {
        factors.push(RiskFactor::new(
            format!("rule:{}", finding.rule.id),
            finding.proposition.clone(),
            i32::from(finding.severity.weight()),
            finding.summary.clone(),
        ));
        factors.extend(finding.factors.iter().cloned());
    }
    factors.push(RiskFactor::new(
        "policy_version",
        "tenant policy applied to this assessment",
        0,
        policy.version.clone(),
    ));
    factors.push(RiskFactor::new(
        "scorer_version",
        "scoring implementation applied to these factors",
        0,
        SCORER_VERSION.to_owned(),
    ));

    let confidence = aggregate_confidence(findings);
    let explanation = explain(primary, findings.len(), score, severity, confidence);

    let assessment = RiskAssessment {
        assessment_id: AssessmentId::new(),
        event_id,
        tenant_id,
        score,
        severity,
        confidence,
        factors,
        policy_version: policy.version.clone(),
        scorer_version: SCORER_VERSION.to_owned(),
        explanation,
        created_at: now,
    };
    assessment.validate().ok()?;
    Some(assessment)
}

fn excess_bonus(excess_percent: u32) -> i32 {
    // One point per 10% past the threshold, capped.
    i32::try_from(excess_percent / 10)
        .unwrap_or(MAX_EXCESS_BONUS)
        .min(MAX_EXCESS_BONUS)
}

/// Map a numeric score onto the response-priority band.
#[must_use]
pub fn severity_for_score(score: u8) -> Severity {
    match score {
        0..=29 => Severity::Low,
        30..=59 => Severity::Medium,
        60..=84 => Severity::High,
        _ => Severity::Critical,
    }
}

fn aggregate_confidence(findings: &[Finding]) -> Confidence {
    let high = findings
        .iter()
        .filter(|finding| finding.confidence == Confidence::High)
        .count();
    let medium = findings
        .iter()
        .filter(|finding| finding.confidence == Confidence::Medium)
        .count();

    if high >= 1 || medium >= 2 {
        Confidence::High
    } else if medium >= 1 {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

fn explain(
    primary: &Finding,
    finding_count: usize,
    score: u8,
    severity: Severity,
    confidence: Confidence,
) -> String {
    format!(
        "Score {score}/100 ({severity} priority, {confidence} confidence) driven by rule '{}' v{}: {}. {} corroborating rule(s) matched. This is a review lead, not proof, and does not authorize any action.",
        primary.rule.id,
        primary.rule.version,
        primary.summary,
        finding_count.saturating_sub(1)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sada_detection::{Detector, DetectorRegistry, JoinBurstDetector};
    use sada_domain::{
        EventId, EventPayload, EventType, EvidenceStatus, GuildId, InstallationId,
        JoinBurstPayload, SecurityEvent,
    };

    fn policy() -> TenantPolicy {
        TenantPolicy::defaults_for(TenantId::new(), OffsetDateTime::now_utc())
    }

    fn event(payload: EventPayload, verified: bool) -> SecurityEvent {
        let now = OffsetDateTime::now_utc();
        SecurityEvent {
            event_id: EventId::new(),
            tenant_id: TenantId::new(),
            installation_id: InstallationId::new(),
            guild_id: GuildId(9),
            event_type: EventType::JoinBurst,
            occurred_at: now,
            observed_at: now,
            received_at: now,
            subject_user_id: None,
            actor_user_id: None,
            payload,
            source_component: "zyrix.test".to_owned(),
            consent_version: "consent-1".to_owned(),
            idempotency_key: "key-000001".to_owned(),
            body_hash: "b".repeat(64),
            evidence_status: if verified {
                EvidenceStatus::Verified
            } else {
                EvidenceStatus::Unverified
            },
            verification_method: "gateway".to_owned(),
        }
    }

    #[test]
    fn no_findings_means_no_assessment() {
        assert!(assess(
            TenantId::new(),
            EventId::new(),
            &policy(),
            &[],
            OffsetDateTime::now_utc()
        )
        .is_none());
    }

    #[test]
    fn verified_large_burst_reaches_incident_threshold() {
        let policy = policy();
        let item = event(
            EventPayload::JoinBurst(JoinBurstPayload {
                join_count: 80,
                new_account_count: 70,
                window_seconds: 60,
            }),
            true,
        );
        let findings = DetectorRegistry::with_default_rules().evaluate(&item, &policy);
        let assessment = assess(
            item.tenant_id,
            item.event_id,
            &policy,
            &findings,
            OffsetDateTime::now_utc(),
        )
        .expect("scored");
        assert!(assessment.score >= policy.incident_score_threshold);
        assert!(assessment.severity >= Severity::High);
        assert_eq!(assessment.scorer_version, SCORER_VERSION);
    }

    #[test]
    fn unverified_observation_is_capped_below_incident_threshold() {
        let policy = policy();
        let item = event(
            EventPayload::JoinBurst(JoinBurstPayload {
                join_count: 200,
                new_account_count: 200,
                window_seconds: 60,
            }),
            false,
        );
        let findings = DetectorRegistry::with_default_rules().evaluate(&item, &policy);
        let assessment = assess(
            item.tenant_id,
            item.event_id,
            &policy,
            &findings,
            OffsetDateTime::now_utc(),
        )
        .expect("scored");
        assert!(assessment.score < policy.incident_score_threshold);
        assert_eq!(assessment.confidence, Confidence::Low);
    }

    #[test]
    fn explanation_names_the_rule_and_the_limit() {
        let policy = policy();
        let item = event(
            EventPayload::JoinBurst(JoinBurstPayload {
                join_count: 40,
                new_account_count: 10,
                window_seconds: 60,
            }),
            true,
        );
        let findings = DetectorRegistry::with_default_rules().evaluate(&item, &policy);
        let assessment = assess(
            item.tenant_id,
            item.event_id,
            &policy,
            &findings,
            OffsetDateTime::now_utc(),
        )
        .expect("scored");
        assert!(assessment.explanation.contains(JoinBurstDetector::RULE.id));
        assert!(assessment.explanation.contains("not proof"));
        assert!(assessment.factors.iter().any(|f| f.id == "policy_version"));
    }

    #[test]
    fn score_bands_are_monotonic() {
        assert_eq!(severity_for_score(0), Severity::Low);
        assert_eq!(severity_for_score(29), Severity::Low);
        assert_eq!(severity_for_score(30), Severity::Medium);
        assert_eq!(severity_for_score(60), Severity::High);
        assert_eq!(severity_for_score(85), Severity::Critical);
        assert_eq!(severity_for_score(100), Severity::Critical);
    }

    #[test]
    fn corroborating_findings_raise_the_score() {
        let policy = policy();
        // Stay below the score ceiling so corroboration remains observable.
        let item = event(
            EventPayload::JoinBurst(JoinBurstPayload {
                join_count: 30,
                new_account_count: 15,
                window_seconds: 60,
            }),
            true,
        );
        let single = JoinBurstDetector.evaluate(&item, &policy).expect("matches");
        let one = assess(
            item.tenant_id,
            item.event_id,
            &policy,
            std::slice::from_ref(&single),
            OffsetDateTime::now_utc(),
        )
        .expect("scored");
        let two = assess(
            item.tenant_id,
            item.event_id,
            &policy,
            &[single.clone(), single],
            OffsetDateTime::now_utc(),
        )
        .expect("scored");
        assert!(two.score > one.score);
    }
}
