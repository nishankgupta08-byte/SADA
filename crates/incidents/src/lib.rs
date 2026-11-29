//! Incident lifecycle and correlation.
//!
//! An incident is a review container, not a verdict. Correlation groups repeat
//! observations of the same behaviour so a reviewer sees one case with a count
//! instead of a hundred disconnected alerts.

use sada_domain::{
    AssessmentId, DomainError, GuildId, Incident, IncidentId, IncidentStatus, Severity, TenantId,
    UserId,
};
use time::OffsetDateTime;

/// Maximum accepted length for generated titles and summaries.
pub const MAX_TITLE_LEN: usize = 200;
pub const MAX_SUMMARY_LEN: usize = 2_000;

/// One scored observation that should be reflected in an incident.
#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub dedup_key: String,
    pub severity: Severity,
    pub score: u8,
    pub rule_id: String,
    pub title: String,
    pub summary: String,
    pub assessment_id: AssessmentId,
    pub observed_at: OffsetDateTime,
}

/// Create the first incident for an observation.
pub fn open(
    tenant_id: TenantId,
    guild_id: GuildId,
    subject_user_id: Option<UserId>,
    observation: &Observation,
    now: OffsetDateTime,
) -> Result<Incident, DomainError> {
    validate_observation(observation)?;

    let incident = Incident {
        incident_id: IncidentId::new(),
        tenant_id,
        guild_id,
        subject_user_id,
        status: IncidentStatus::Open,
        severity: observation.severity,
        title: observation.title.clone(),
        summary: observation.summary.clone(),
        dedup_key: observation.dedup_key.clone(),
        risk_assessment_id: observation.assessment_id,
        event_count: 1,
        first_seen_at: observation.observed_at,
        last_seen_at: observation.observed_at,
        created_at: now,
        updated_at: now,
    };
    Ok(incident)
}

/// Fold a new observation into an existing active incident.
///
/// Severity only escalates automatically. De-escalation is a human decision and
/// must go through [`transition`] with a recorded rationale.
pub fn apply(
    current: &Incident,
    observation: &Observation,
    now: OffsetDateTime,
) -> Result<Incident, DomainError> {
    if !current.status.is_active() {
        return Err(DomainError::Conflict(
            "cannot append to a closed incident; reopen it first".to_owned(),
        ));
    }
    if current.dedup_key != observation.dedup_key {
        return Err(DomainError::Conflict(
            "observation does not belong to this incident".to_owned(),
        ));
    }
    validate_observation(observation)?;

    let mut next = current.clone();
    next.event_count = current.event_count.saturating_add(1);
    next.last_seen_at = current.last_seen_at.max(observation.observed_at);
    next.first_seen_at = current.first_seen_at.min(observation.observed_at);
    next.updated_at = now;
    if observation.severity > current.severity {
        next.severity = observation.severity;
    }
    if observation.assessment_id != current.risk_assessment_id {
        // The incident points at the most recent assessment so a reviewer can
        // see the latest evidence, while earlier assessments stay immutable.
        next.risk_assessment_id = observation.assessment_id;
    }
    Ok(next)
}

/// Allowed status changes.
#[must_use]
pub fn is_allowed_transition(from: IncidentStatus, to: IncidentStatus) -> bool {
    matches!(
        (from, to),
        (
            IncidentStatus::Open,
            IncidentStatus::Acknowledged | IncidentStatus::Closed
        ) | (
            IncidentStatus::Acknowledged,
            IncidentStatus::Open | IncidentStatus::Closed
        ) | (IncidentStatus::Closed, IncidentStatus::Open)
    )
}

/// Apply a status change. Closing and reopening require a rationale.
pub fn transition(
    current: &Incident,
    to: IncidentStatus,
    reason: &str,
    now: OffsetDateTime,
) -> Result<Incident, DomainError> {
    if !is_allowed_transition(current.status, to) {
        return Err(DomainError::Conflict(format!(
            "illegal incident transition {} -> {}",
            current.status.as_str(),
            to.as_str()
        )));
    }
    let reason = reason.trim();
    if matches!(to, IncidentStatus::Closed | IncidentStatus::Open)
        && current.status != to
        && reason.len() < 8
    {
        return Err(DomainError::Policy(
            "closing or reopening an incident requires a rationale of at least 8 characters"
                .to_owned(),
        ));
    }
    if reason.len() > 512 {
        return Err(DomainError::Policy(
            "transition rationale exceeds 512 characters".to_owned(),
        ));
    }

    let mut next = current.clone();
    next.status = to;
    next.updated_at = now;
    Ok(next)
}

fn validate_observation(observation: &Observation) -> Result<(), DomainError> {
    if observation.dedup_key.trim().is_empty() || observation.dedup_key.len() > 200 {
        return Err(DomainError::Validation(
            "dedup_key must be 1..=200 characters".to_owned(),
        ));
    }
    if observation.title.trim().is_empty() || observation.title.len() > MAX_TITLE_LEN {
        return Err(DomainError::Validation(format!(
            "incident title must be 1..={MAX_TITLE_LEN} characters"
        )));
    }
    if observation.summary.len() > MAX_SUMMARY_LEN {
        return Err(DomainError::Validation(format!(
            "incident summary exceeds {MAX_SUMMARY_LEN} characters"
        )));
    }
    if observation.score > 100 {
        return Err(DomainError::Validation(
            "observation score must be 0..=100".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    fn observation(severity: Severity, score: u8) -> Observation {
        Observation {
            dedup_key: "77:join_burst.volume:555".to_owned(),
            severity,
            score,
            rule_id: "join_burst.volume".to_owned(),
            title: "Join burst in guild 77".to_owned(),
            summary: "Join volume above threshold.".to_owned(),
            assessment_id: AssessmentId::new(),
            observed_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn opening_records_the_first_observation() {
        let obs = observation(Severity::High, 70);
        let incident = open(
            TenantId::new(),
            GuildId(77),
            Some(UserId(555)),
            &obs,
            OffsetDateTime::now_utc(),
        )
        .expect("opens");
        assert_eq!(incident.event_count, 1);
        assert_eq!(incident.status, IncidentStatus::Open);
        assert_eq!(incident.severity, Severity::High);
    }

    #[test]
    fn applying_increments_count_and_escalates_severity() {
        let obs = observation(Severity::Medium, 40);
        let incident = open(
            TenantId::new(),
            GuildId(77),
            None,
            &obs,
            OffsetDateTime::now_utc(),
        )
        .expect("opens");
        let later = observation(Severity::Critical, 95);
        let updated = apply(&incident, &later, OffsetDateTime::now_utc()).expect("applies");
        assert_eq!(updated.event_count, 2);
        assert_eq!(updated.severity, Severity::Critical);
    }

    #[test]
    fn applying_never_lowers_severity() {
        let obs = observation(Severity::Critical, 95);
        let incident = open(
            TenantId::new(),
            GuildId(77),
            None,
            &obs,
            OffsetDateTime::now_utc(),
        )
        .expect("opens");
        let later = observation(Severity::Low, 12);
        let updated = apply(&incident, &later, OffsetDateTime::now_utc()).expect("applies");
        assert_eq!(updated.severity, Severity::Critical);
    }

    #[test]
    fn closed_incidents_reject_new_observations() {
        let obs = observation(Severity::High, 70);
        let incident = open(
            TenantId::new(),
            GuildId(77),
            None,
            &obs,
            OffsetDateTime::now_utc(),
        )
        .expect("opens");
        let closed = transition(
            &incident,
            IncidentStatus::Closed,
            "handled by staff",
            OffsetDateTime::now_utc(),
        )
        .expect("closes");
        assert!(apply(&closed, &obs, OffsetDateTime::now_utc()).is_err());
    }

    #[test]
    fn closing_requires_a_rationale() {
        let obs = observation(Severity::High, 70);
        let incident = open(
            TenantId::new(),
            GuildId(77),
            None,
            &obs,
            OffsetDateTime::now_utc(),
        )
        .expect("opens");
        assert!(transition(
            &incident,
            IncidentStatus::Closed,
            "ok",
            OffsetDateTime::now_utc()
        )
        .is_err());
        assert!(transition(
            &incident,
            IncidentStatus::Closed,
            "duplicate of case 12",
            OffsetDateTime::now_utc()
        )
        .is_ok());
    }

    #[test]
    fn illegal_transitions_are_rejected() {
        assert!(!is_allowed_transition(
            IncidentStatus::Closed,
            IncidentStatus::Acknowledged
        ));
        assert!(is_allowed_transition(
            IncidentStatus::Closed,
            IncidentStatus::Open
        ));
    }

    #[test]
    fn first_and_last_seen_span_the_observations() {
        let start = OffsetDateTime::now_utc();
        let obs = Observation {
            observed_at: start,
            ..observation(Severity::Medium, 40)
        };
        let incident = open(TenantId::new(), GuildId(77), None, &obs, start).expect("opens");
        let later = Observation {
            observed_at: start + Duration::minutes(5),
            ..observation(Severity::Medium, 40)
        };
        let updated = apply(&incident, &later, start + Duration::minutes(5)).expect("applies");
        assert_eq!(updated.first_seen_at, start);
        assert_eq!(updated.last_seen_at, start + Duration::minutes(5));
    }

    #[test]
    fn foreign_dedup_key_is_rejected() {
        let obs = observation(Severity::Medium, 40);
        let incident = open(
            TenantId::new(),
            GuildId(77),
            None,
            &obs,
            OffsetDateTime::now_utc(),
        )
        .expect("opens");
        let other = Observation {
            dedup_key: "88:mass_mention.volume:guild".to_owned(),
            ..observation(Severity::Medium, 40)
        };
        assert!(apply(&incident, &other, OffsetDateTime::now_utc()).is_err());
    }
}
