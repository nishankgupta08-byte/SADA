# Module status registry

**Status: foundational Rust Core implemented and tested; all 49 feature modules remain Planned.**

This registry is authoritative for delivery status. A feature module advances only when feature-specific code, review, and test evidence exists. Shared foundation primitives are tracked separately below; they do not by themselves make a module Implemented or Tested. The canonical catalogue is the [documentation index](README.md).

## Status definitions

| Status | Meaning |
|---|---|
| Planned | Specification exists; feature-specific implementation has not been accepted. |
| Designed | Feature-specific contracts and design review are complete; code is not accepted. |
| In development | Feature-specific code exists but required tests and review are incomplete. |
| Implemented | Feature-specific code and tests are accepted; operational integration is incomplete. |
| Tested | Feature-specific behavior has reproducible test evidence in CI. |
| Integrated | Tested and connected through the supported adapter and operational workflow. |

## Feature modules

| # | Module | Status | Evidence |
|---:|---|---|---|
| 1 | [Global Ban System](./global-ban-system/README.md) | Planned | [specification](./global-ban-system/README.md) |
| 2 | [Threat Intelligence Network](./threat-intelligence-network/README.md) | Planned | [specification](./threat-intelligence-network/README.md) |
| 3 | [Threat DNA](./threat-dna/README.md) | Planned | [specification](./threat-dna/README.md) |
| 4 | [Early Raid Detection](./early-raid-detection/README.md) | Planned | [specification](./early-raid-detection/README.md) |
| 5 | [Scam and Phishing Intelligence](./scam-and-phishing-intelligence/README.md) | Planned | [specification](./scam-and-phishing-intelligence/README.md) |
| 6 | [Security Health Monitor](./security-health-monitor/README.md) | Planned | [specification](./security-health-monitor/README.md) |
| 7 | [Suspicious Admin Activity](./suspicious-admin-activity/README.md) | Planned | [specification](./suspicious-admin-activity/README.md) |
| 8 | [Emergency Response Playbooks](./emergency-response-playbooks/README.md) | Planned | [specification](./emergency-response-playbooks/README.md) |
| 9 | [Attack Impact Simulator](./attack-impact-simulator/README.md) | Planned | [specification](./attack-impact-simulator/README.md) |
| 10 | [Ban Evasion Intelligence](./ban-evasion-intelligence/README.md) | Planned | [specification](./ban-evasion-intelligence/README.md) |
| 11 | [Incident Timeline](./incident-timeline/README.md) | Planned | [specification](./incident-timeline/README.md) |
| 12 | [Evidence Vault](./evidence-vault/README.md) | Planned | [specification](./evidence-vault/README.md) |
| 13 | [Trust and Reliability Engine](./trust-and-reliability-engine/README.md) | Planned | [specification](./trust-and-reliability-engine/README.md) |
| 14 | [Security Advisory Network](./security-advisory-network/README.md) | Planned | [specification](./security-advisory-network/README.md) |
| 15 | [Attack Campaign Tracker](./attack-campaign-tracker/README.md) | Planned | [specification](./attack-campaign-tracker/README.md) |
| 16 | [Security Simulation Mode](./security-simulation-mode/README.md) | Planned | [specification](./security-simulation-mode/README.md) |
| 17 | [Incident Recovery Assistant](./incident-recovery-assistant/README.md) | Planned | [specification](./incident-recovery-assistant/README.md) |
| 18 | [Threat Intelligence API](./threat-intelligence-api/README.md) | Planned | [specification](./threat-intelligence-api/README.md) |
| 19 | [Security Observatory](./security-observatory/README.md) | Planned | [specification](./security-observatory/README.md) |
| 20 | [Bot Security Intelligence](./bot-security-intelligence/README.md) | Planned | [specification](./bot-security-intelligence/README.md) |
| 21 | [OAuth and Third-Party App Security](./oauth-and-third-party-app-security/README.md) | Planned | [specification](./oauth-and-third-party-app-security/README.md) |
| 22 | [Bot Permission Drift Detection](./bot-permission-drift-detection/README.md) | Planned | [specification](./bot-permission-drift-detection/README.md) |
| 23 | [Bot Compromise Early Warning](./bot-compromise-early-warning/README.md) | Planned | [specification](./bot-compromise-early-warning/README.md) |
| 24 | [Integration Supply Chain Intelligence](./integration-supply-chain-intelligence/README.md) | Planned | [specification](./integration-supply-chain-intelligence/README.md) |
| 25 | [Administrative Identity Protection](./administrative-identity-protection/README.md) | Planned | [specification](./administrative-identity-protection/README.md) |
| 26 | [Privilege Escalation Path Analyzer](./privilege-escalation-path-analyzer/README.md) | Planned | [specification](./privilege-escalation-path-analyzer/README.md) |
| 27 | [Destructive Action Circuit Breaker](./destructive-action-circuit-breaker/README.md) | Planned | [specification](./destructive-action-circuit-breaker/README.md) |
| 28 | [Invite Link Security Monitor](./invite-link-security-monitor/README.md) | Planned | [specification](./invite-link-security-monitor/README.md) |
| 29 | [Staff and Support Impersonation Detection](./staff-and-support-impersonation-detection/README.md) | Planned | [specification](./staff-and-support-impersonation-detection/README.md) |
| 30 | [Social Engineering Attack Detection](./social-engineering-attack-detection/README.md) | Planned | [specification](./social-engineering-attack-detection/README.md) |
| 31 | [Advanced Spam Evasion Detection](./advanced-spam-evasion-detection/README.md) | Planned | [specification](./advanced-spam-evasion-detection/README.md) |
| 32 | [Mass Mention and Role Abuse Protection](./mass-mention-and-role-abuse-protection/README.md) | Planned | [specification](./mass-mention-and-role-abuse-protection/README.md) |
| 33 | [Raid Source and Entry Analysis](./raid-source-and-entry-analysis/README.md) | Planned | [specification](./raid-source-and-entry-analysis/README.md) |
| 34 | [Moderation Audit Integrity Monitor](./moderation-audit-integrity-monitor/README.md) | Planned | [specification](./moderation-audit-integrity-monitor/README.md) |
| 35 | [Configuration Drift Detection](./configuration-drift-detection/README.md) | Planned | [specification](./configuration-drift-detection/README.md) |
| 36 | [Malicious Attachment Intelligence](./malicious-attachment-intelligence/README.md) | Planned | [specification](./malicious-attachment-intelligence/README.md) |
| 37 | [QR Code Threat Detection](./qr-code-threat-detection/README.md) | Planned | [specification](./qr-code-threat-detection/README.md) |
| 38 | [Short Link and Redirect Security](./short-link-and-redirect-security/README.md) | Planned | [specification](./short-link-and-redirect-security/README.md) |
| 39 | [Malicious File Campaign Correlation](./malicious-file-campaign-correlation/README.md) | Planned | [specification](./malicious-file-campaign-correlation/README.md) |
| 40 | [External Threat Feed Intelligence](./external-threat-feed-intelligence/README.md) | Planned | [specification](./external-threat-feed-intelligence/README.md) |
| 41 | [SADA API Abuse Protection](./sada-api-abuse-protection/README.md) | Planned | [specification](./sada-api-abuse-protection/README.md) |
| 42 | [Tenant Isolation Security](./tenant-isolation-security/README.md) | Planned | [specification](./tenant-isolation-security/README.md) |
| 43 | [SADA Operator Activity Monitoring](./sada-operator-activity-monitoring/README.md) | Planned | [specification](./sada-operator-activity-monitoring/README.md) |
| 44 | [Secret and Credential Exposure Monitor](./secret-and-credential-exposure-monitor/README.md) | Planned | [specification](./secret-and-credential-exposure-monitor/README.md) |
| 45 | [Dependency Vulnerability Intelligence](./dependency-vulnerability-intelligence/README.md) | Planned | [specification](./dependency-vulnerability-intelligence/README.md) |
| 46 | [Secure Build and Release Verification](./secure-build-and-release-verification/README.md) | Planned | [specification](./secure-build-and-release-verification/README.md) |
| 47 | [Security Patch and Exposure Advisory](./security-patch-and-exposure-advisory/README.md) | Planned | [specification](./security-patch-and-exposure-advisory/README.md) |
| 48 | [Threat Intelligence Expiration and Revocation](./threat-intelligence-expiration-and-revocation/README.md) | Planned | [specification](./threat-intelligence-expiration-and-revocation/README.md) |
| 49 | [AI Security and Prompt Injection Protection](./ai-security-and-prompt-injection-protection/README.md) | Planned | [specification](./ai-security-and-prompt-injection-protection/README.md) |

## Foundation capabilities

These shared primitives support future modules. They are implemented and tested, but they are not module completion evidence.

| Capability | Status | Evidence |
|---|---|---|
| Rust workspace and binary startup | Tested | [workspace manifest](../Cargo.toml), [entrypoint](../src/main.rs), [runtime composition](../crates/core/src/lib.rs) |
| Validated configuration and graceful shutdown | Tested | [configuration](../crates/core/src/config.rs), [runtime](../crates/core/src/lib.rs) |
| Versioned HTTP API, safe errors, health, readiness, metrics | Tested | [router](../crates/api/src/router.rs), [HTTP behavior tests](../crates/api/tests/http.rs) |
| Scoped bearer authentication and HMAC request signing | Tested | [authentication middleware](../crates/api/src/auth.rs), [security primitives](../crates/security/src/lib.rs) |
| Tenant-scoped repositories and atomic ingest commit | Tested | [store port](../crates/application/src/interfaces.rs), [PostgreSQL transaction](../crates/database/src/transactions.rs) |
| PostgreSQL migration and constraints | Tested | [migration](../migrations/0001_init.sql), [PostgreSQL tests](../crates/database/tests/postgres.rs) |
| Detection, deterministic risk scoring, incidents, audit chain | Tested | [domain services](../crates/application/src/services.rs), [audit primitives](../crates/audit/src/lib.rs), [HTTP behavior tests](../crates/api/tests/http.rs) |
| Intelligence add/list/revoke and evidence metadata | Tested | [HTTP behavior tests](../crates/api/tests/http.rs) |

## Evidence policy

- CI results are recorded in [CI report](engineering/CI_REPORT.md) after each validated push.
- Do not use a passing build, a generic API test, or a shared primitive to advance a feature module.
- Do not advance a module to Tested without a reproducible test that names the module behavior.
- Do not describe the Python Zyrix adapter, Discord actions, deployment, or live collection as implemented.
