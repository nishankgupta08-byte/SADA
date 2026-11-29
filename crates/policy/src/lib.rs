//! Tenant policy resolution and change control.
//!
//! Policies are versioned. Every assessment cites the version it used, so a
//! threshold change never silently rewrites the meaning of an old score.

use sada_domain::{DomainError, TenantId, TenantPolicy};
use time::OffsetDateTime;

/// Longest accepted policy version string.
pub const MAX_VERSION_LEN: usize = 64;

/// A requested policy change, carrying the operator rationale that will be
/// written to the audit log alongside the new revision.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyChange {
    pub expected_version: String,
    pub next: TenantPolicy,
    pub reason: String,
}

/// Resolve the policy for a tenant.
///
/// A tenant without a stored policy gets the conservative defaults, which is
/// an explicit decision rather than an implicit fallback to "detect nothing".
pub fn resolve(
    tenant_id: TenantId,
    stored: Option<TenantPolicy>,
    now: OffsetDateTime,
) -> Result<TenantPolicy, DomainError> {
    match stored {
        Some(policy) => {
            if policy.tenant_id != tenant_id {
                return Err(DomainError::Unauthorized(
                    "policy row belongs to a different tenant".to_owned(),
                ));
            }
            policy.validate()?;
            Ok(policy)
        }
        None => {
            let policy = TenantPolicy::defaults_for(tenant_id, now);
            policy.validate()?;
            Ok(policy)
        }
    }
}

/// Validate a proposed change against the currently stored revision.
///
/// The version must move forward and the caller must supply a rationale; both
/// are audit requirements, not niceties.
pub fn validate_change(
    current: &TenantPolicy,
    change: &PolicyChange,
    now: OffsetDateTime,
) -> Result<TenantPolicy, DomainError> {
    if current.tenant_id != change.next.tenant_id {
        return Err(DomainError::Unauthorized(
            "cannot change another tenant's policy".to_owned(),
        ));
    }
    if change.expected_version != current.version {
        return Err(DomainError::Conflict(format!(
            "policy revision changed: expected {} but stored is {}",
            change.expected_version, current.version
        )));
    }
    let reason = change.reason.trim();
    if reason.len() < 8 {
        return Err(DomainError::Policy(
            "policy changes require a rationale of at least 8 characters".to_owned(),
        ));
    }
    if reason.len() > 512 {
        return Err(DomainError::Policy(
            "policy rationale exceeds 512 characters".to_owned(),
        ));
    }
    if change.next.version == current.version {
        return Err(DomainError::Policy(
            "policy version must change with the thresholds".to_owned(),
        ));
    }
    if change.next.version.len() > MAX_VERSION_LEN {
        return Err(DomainError::Policy(format!(
            "policy version exceeds {MAX_VERSION_LEN} characters"
        )));
    }
    change.next.validate()?;

    let mut next = change.next.clone();
    next.updated_at = now;
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current() -> TenantPolicy {
        TenantPolicy::defaults_for(TenantId::new(), OffsetDateTime::now_utc())
    }

    #[test]
    fn missing_policy_resolves_to_validated_defaults() {
        let tenant = TenantId::new();
        let policy = resolve(tenant, None, OffsetDateTime::now_utc()).expect("defaults");
        assert_eq!(policy.tenant_id, tenant);
        assert!(policy.mass_mention_threshold > 0);
    }

    #[test]
    fn foreign_policy_row_is_rejected() {
        let stored = TenantPolicy::defaults_for(TenantId::new(), OffsetDateTime::now_utc());
        assert!(resolve(TenantId::new(), Some(stored), OffsetDateTime::now_utc()).is_err());
    }

    #[test]
    fn change_requires_a_real_rationale() {
        let current = current();
        let mut next = current.clone();
        next.version = "policy-2".to_owned();
        let change = PolicyChange {
            expected_version: current.version.clone(),
            next,
            reason: "tweak".to_owned(),
        };
        assert!(validate_change(&current, &change, OffsetDateTime::now_utc()).is_err());
    }

    #[test]
    fn change_requires_a_new_version() {
        let current = current();
        let change = PolicyChange {
            expected_version: current.version.clone(),
            next: current.clone(),
            reason: "raise the join threshold for a large server".to_owned(),
        };
        assert!(validate_change(&current, &change, OffsetDateTime::now_utc()).is_err());
    }

    #[test]
    fn stale_expected_version_conflicts() {
        let current = current();
        let mut next = current.clone();
        next.version = "policy-9".to_owned();
        next.join_burst_threshold = 40;
        let change = PolicyChange {
            expected_version: "policy-0".to_owned(),
            next,
            reason: "raise the join threshold for a large server".to_owned(),
        };
        assert!(matches!(
            validate_change(&current, &change, OffsetDateTime::now_utc()),
            Err(DomainError::Conflict(_))
        ));
    }

    #[test]
    fn valid_change_is_stamped_with_server_time() {
        let current = current();
        let now = OffsetDateTime::now_utc();
        let mut next = current.clone();
        next.version = "policy-2".to_owned();
        next.mass_mention_threshold = 25;
        let change = PolicyChange {
            expected_version: current.version.clone(),
            next,
            reason: "server grew past the default mention volume".to_owned(),
        };
        let applied = validate_change(&current, &change, now).expect("applies");
        assert_eq!(applied.mass_mention_threshold, 25);
        assert_eq!(applied.updated_at, now);
    }
}
