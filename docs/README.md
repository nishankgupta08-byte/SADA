# SADA Documentation Index

**Status: foundational Rust Core implemented and tested; all 49 feature modules remain specifications.**

SADA is an independent security intelligence platform for explicitly opted-in Discord communities. The catalogue contains 49 feature specifications plus shared architecture, governance, standards and implementation planning. Feature-specific status is tracked in the [module status registry](MODULE_STATUS.md); shared Core primitives do not advance a module.

## Start here

- [Project development path](../PATH.md) — current status, delivery stages, and gates.
- [Module status registry](MODULE_STATUS.md) — authoritative delivery status for all 49 modules.
- [AI implementation handoff](ai/IMPLEMENTATION-HANDOFF.md) and [AI contributor references](ai/README.md).
- [System architecture](system-architecture/README.md)
- [Security and governance](security-and-governance/README.md)
- [Shared standards](shared-standards/README.md)
- [Implementation roadmap](implementation-roadmap/README.md)
- [Original independent-engine note](../architecture/independent-sada-engine.md)

## Existing feature modules (1–19)

| # | Module | Specification |
|---:|---|---|
| 1 | [Global Ban System](./global-ban-system/README.md) | [README](./global-ban-system/README.md) |
| 2 | [Threat Intelligence Network](./threat-intelligence-network/README.md) | [README](./threat-intelligence-network/README.md) |
| 3 | [Threat DNA](./threat-dna/README.md) | [README](./threat-dna/README.md) |
| 4 | [Early Raid Detection](./early-raid-detection/README.md) | [README](./early-raid-detection/README.md) |
| 5 | [Scam and Phishing Intelligence](./scam-and-phishing-intelligence/README.md) | [README](./scam-and-phishing-intelligence/README.md) |
| 6 | [Security Health Monitor](./security-health-monitor/README.md) | [README](./security-health-monitor/README.md) |
| 7 | [Suspicious Admin Activity](./suspicious-admin-activity/README.md) | [README](./suspicious-admin-activity/README.md) |
| 8 | [Emergency Response Playbooks](./emergency-response-playbooks/README.md) | [README](./emergency-response-playbooks/README.md) |
| 9 | [Attack Impact Simulator](./attack-impact-simulator/README.md) | [README](./attack-impact-simulator/README.md) |
| 10 | [Ban Evasion Intelligence](./ban-evasion-intelligence/README.md) | [README](./ban-evasion-intelligence/README.md) |
| 11 | [Incident Timeline](./incident-timeline/README.md) | [README](./incident-timeline/README.md) |
| 12 | [Evidence Vault](./evidence-vault/README.md) | [README](./evidence-vault/README.md) |
| 13 | [Trust and Reliability Engine](./trust-and-reliability-engine/README.md) | [README](./trust-and-reliability-engine/README.md) |
| 14 | [Security Advisory Network](./security-advisory-network/README.md) | [README](./security-advisory-network/README.md) |
| 15 | [Attack Campaign Tracker](./attack-campaign-tracker/README.md) | [README](./attack-campaign-tracker/README.md) |
| 16 | [Security Simulation Mode](./security-simulation-mode/README.md) | [README](./security-simulation-mode/README.md) |
| 17 | [Incident Recovery Assistant](./incident-recovery-assistant/README.md) | [README](./incident-recovery-assistant/README.md) |
| 18 | [Threat Intelligence API](./threat-intelligence-api/README.md) | [README](./threat-intelligence-api/README.md) |
| 19 | [Security Observatory](./security-observatory/README.md) | [README](./security-observatory/README.md) |

## Bot, integration and identity security (20–26)

| # | Module | Specification |
|---:|---|---|
| 20 | [Bot Security Intelligence](./bot-security-intelligence/README.md) | [README](./bot-security-intelligence/README.md) |
| 21 | [OAuth and Third-Party App Security](./oauth-and-third-party-app-security/README.md) | [README](./oauth-and-third-party-app-security/README.md) |
| 22 | [Bot Permission Drift Detection](./bot-permission-drift-detection/README.md) | [README](./bot-permission-drift-detection/README.md) |
| 23 | [Bot Compromise Early Warning](./bot-compromise-early-warning/README.md) | [README](./bot-compromise-early-warning/README.md) |
| 24 | [Integration Supply Chain Intelligence](./integration-supply-chain-intelligence/README.md) | [README](./integration-supply-chain-intelligence/README.md) |
| 25 | [Administrative Identity Protection](./administrative-identity-protection/README.md) | [README](./administrative-identity-protection/README.md) |
| 26 | [Privilege Escalation Path Analyzer](./privilege-escalation-path-analyzer/README.md) | [README](./privilege-escalation-path-analyzer/README.md) |

## Attack prevention and detection (27–35)

| # | Module | Specification |
|---:|---|---|
| 27 | [Destructive Action Circuit Breaker](./destructive-action-circuit-breaker/README.md) | [README](./destructive-action-circuit-breaker/README.md) |
| 28 | [Invite Link Security Monitor](./invite-link-security-monitor/README.md) | [README](./invite-link-security-monitor/README.md) |
| 29 | [Staff and Support Impersonation Detection](./staff-and-support-impersonation-detection/README.md) | [README](./staff-and-support-impersonation-detection/README.md) |
| 30 | [Social Engineering Attack Detection](./social-engineering-attack-detection/README.md) | [README](./social-engineering-attack-detection/README.md) |
| 31 | [Advanced Spam Evasion Detection](./advanced-spam-evasion-detection/README.md) | [README](./advanced-spam-evasion-detection/README.md) |
| 32 | [Mass Mention and Role Abuse Protection](./mass-mention-and-role-abuse-protection/README.md) | [README](./mass-mention-and-role-abuse-protection/README.md) |
| 33 | [Raid Source and Entry Analysis](./raid-source-and-entry-analysis/README.md) | [README](./raid-source-and-entry-analysis/README.md) |
| 34 | [Moderation Audit Integrity Monitor](./moderation-audit-integrity-monitor/README.md) | [README](./moderation-audit-integrity-monitor/README.md) |
| 35 | [Configuration Drift Detection](./configuration-drift-detection/README.md) | [README](./configuration-drift-detection/README.md) |

## Malware, phishing and malicious content (36–40)

| # | Module | Specification |
|---:|---|---|
| 36 | [Malicious Attachment Intelligence](./malicious-attachment-intelligence/README.md) | [README](./malicious-attachment-intelligence/README.md) |
| 37 | [QR Code Threat Detection](./qr-code-threat-detection/README.md) | [README](./qr-code-threat-detection/README.md) |
| 38 | [Short Link and Redirect Security](./short-link-and-redirect-security/README.md) | [README](./short-link-and-redirect-security/README.md) |
| 39 | [Malicious File Campaign Correlation](./malicious-file-campaign-correlation/README.md) | [README](./malicious-file-campaign-correlation/README.md) |
| 40 | [External Threat Feed Intelligence](./external-threat-feed-intelligence/README.md) | [README](./external-threat-feed-intelligence/README.md) |

## SADA platform and infrastructure security (41–47)

| # | Module | Specification |
|---:|---|---|
| 41 | [SADA API Abuse Protection](./sada-api-abuse-protection/README.md) | [README](./sada-api-abuse-protection/README.md) |
| 42 | [Tenant Isolation Security](./tenant-isolation-security/README.md) | [README](./tenant-isolation-security/README.md) |
| 43 | [SADA Operator Activity Monitoring](./sada-operator-activity-monitoring/README.md) | [README](./sada-operator-activity-monitoring/README.md) |
| 44 | [Secret and Credential Exposure Monitor](./secret-and-credential-exposure-monitor/README.md) | [README](./secret-and-credential-exposure-monitor/README.md) |
| 45 | [Dependency Vulnerability Intelligence](./dependency-vulnerability-intelligence/README.md) | [README](./dependency-vulnerability-intelligence/README.md) |
| 46 | [Secure Build and Release Verification](./secure-build-and-release-verification/README.md) | [README](./secure-build-and-release-verification/README.md) |
| 47 | [Security Patch and Exposure Advisory](./security-patch-and-exposure-advisory/README.md) | [README](./security-patch-and-exposure-advisory/README.md) |

## Advanced security intelligence (48–49)

| # | Module | Specification |
|---:|---|---|
| 48 | [Threat Intelligence Expiration and Revocation](./threat-intelligence-expiration-and-revocation/README.md) | [README](./threat-intelligence-expiration-and-revocation/README.md) |
| 49 | [AI Security and Prompt Injection Protection](./ai-security-and-prompt-injection-protection/README.md) | [README](./ai-security-and-prompt-injection-protection/README.md) |

## Architecture and governance

The shared contracts are authoritative for event schemas, evidence, severity, confidence, cases, API errors, idempotency and audit. Feature modules own only domain projections and reference canonical records. Rust implements SADA Core; PostgreSQL is authoritative through the checked-in migration; a separate Python Zyrix adapter remains proposed and would own Discord credentials and actions.

Every module is proposed. Scores and anomaly findings are review leads, never punishment authority. Guild opt-ins are separate and disabled by default; SADA Core has no Discord token or moderation capability. See the [project roadmap](implementation-roadmap/README.md), [open decisions](implementation-roadmap/06-open-questions-and-decisions.md), and [CI report](engineering/CI_REPORT.md).

## Engineering and repository operations

- [Engineering documentation](engineering/README.md)
- [CI report](engineering/CI_REPORT.md) and [CI setup](engineering/CI_SETUP.md)
- [Development standards](engineering/DEVELOPMENT-STANDARDS.md)
- [CI/CD strategy](engineering/CI-CD-STRATEGY.md)
- [GitHub repository setup](engineering/GITHUB-REPOSITORY-SETUP.md)
- [Release process](engineering/RELEASE-PROCESS.md)
- [Quality assurance](engineering/QUALITY-ASSURANCE.md)
- [Third-party notices](engineering/THIRD-PARTY-NOTICES.md)
