# SADA Website Security Platform — Execution Plan

**Repository:** `nishankgupta08-byte/SADA`  
**Planning branch:** `planning/website-security-platform`  
**Status:** Proposed; awaiting product/architecture approval  
**Scope:** Transform SADA from a Discord-community security design into a cloud SaaS for website, API, and server security. This document is a delivery plan, not evidence that features exist.

## 1. Objective

Build a multi-tenant SaaS for individual developers and businesses to register web assets they control, verify ownership, continuously monitor their security posture, review evidence-backed findings, and track remediation.

### MVP outcome

A user can:
1. Create an account and workspace.
2. Add a domain or website and prove control of it.
3. Enable read-only, low-impact monitoring for that verified asset.
4. View prioritized findings with evidence, timestamps, confidence, and remediation guidance.
5. See scan history and acknowledge or resolve findings.
6. Receive configurable notifications.
7. Manage workspace members and asset access without crossing tenant boundaries.

**MVP is not** an exploit platform, penetration-testing service, automatic remediation engine, or public reputation/blacklist network.

## 2. Repository facts and migration strategy

The fork currently contains a Rust workspace (root package plus 17 workspace crates), a PostgreSQL migration, API/authentication, tenant-scoped persistence, audit/event/incident primitives, and CI checks. The README, PATH, module registry, and engineering docs describe this foundation as implemented/tested. All 49 catalogue modules are still proposals.

There are material documentation conflicts: `AGENTS.md` and `docs/ai/IMPLEMENTATION-HANDOFF.md` describe the repository as having no Rust Core, while current README/PATH/testing docs describe a tested Core. The existing architecture, migration, and most feature specifications are Discord/guild-specific. The repository also has no frontend package.

**Rules for the transformation**
- Keep the upstream `zyrixdevs/SADA` untouched; work only in this fork and this planning branch until the plan is approved.
- Preserve migration `0001_init.sql`; never rewrite historical migrations.
- Audit the current Core before reuse. Reuse generic primitives only when their contracts are genuinely domain-neutral and tests prove that.
- Do not carry Discord-specific concepts (guild IDs, bot permissions, Discord tokens, moderation actions, Discord event payloads) into the website-security domain model.
- Add web-security schema through new forward-only migrations. Existing Discord-oriented tables may remain temporarily as legacy; do not silently repurpose their meaning.
- Resolve stale repository instructions before implementation so future agents do not receive contradictory guidance.

## 3. Capability map

These are stable module IDs for planning. The boundaries and build order must be approved before writing detailed module specifications.

| Module ID | Responsibility | Depends on |
|---|---|---|
| `identity-workspaces` | Accounts, sessions, organizations/workspaces, roles, membership | — |
| `asset-registry` | Sites, domains, APIs, environments, ownership verification | identity-workspaces |
| `safe-monitoring` | DNS/TLS/HTTP observations, scheduled checks, bounded scan jobs | asset-registry |
| `finding-management` | Findings, evidence, severity, confidence, lifecycle, deduplication | safe-monitoring |
| `vulnerability-intelligence` | Dependency/SBOM and advisory matching, versioned sources | asset-registry, finding-management |
| `security-dashboard` | Workspace and asset views, posture summaries, history | identity-workspaces, asset-registry, finding-management |
| `notifications` | Email/webhook delivery, preferences, deduplication, retry | finding-management |
| `integrations-api` | Public API, CI integrations, signed webhooks, API credentials | identity-workspaces, asset-registry |
| `governance-audit` | Audit trail, retention, export/deletion, operator controls | identity-workspaces, finding-management |
| `platform-operations` | Observability, quotas, billing readiness, backups, deployment | all modules |

**Build order:** identity-workspaces → asset-registry → safe-monitoring → finding-management → security-dashboard → notifications. Vulnerability intelligence and integrations-api follow the stable asset/finding contracts. Governance-audit and platform-operations are cross-cutting and must be designed before any production data collection.

## 4. Target architecture

- **Frontend:** Next.js App Router, TypeScript, Tailwind, accessible component system, and Playwright end-to-end tests.
- **Backend:** Rust + Axum modular service, retaining only audited reusable Core crates.
- **Database:** PostgreSQL as the source of truth; tenant isolation enforced in authorization and database access patterns.
- **Background work:** separate Rust worker process. Start with a PostgreSQL-backed job/outbox design; introduce Redis/NATS only when measured throughput or reliability requirements justify it.
- **Evidence/object storage:** private S3-compatible storage such as Cloudflare R2, with short-lived authorized access and retention controls.
- **Deployment:** containerized services behind a managed edge/reverse proxy. Select a hosting topology after a cost, data-residency, and operational review.
- **Contracts:** versioned API schemas, generated/validated frontend client types, request IDs, idempotency, safe error envelopes, and explicit API rate limits.

### Core domain model

Initial web-security concepts should include:
- `workspaces`, `workspace_memberships`, `roles`
- `assets`, `asset_domains`, `asset_verifications`
- `scan_profiles`, `scan_jobs`, `scan_observations`
- `findings`, `finding_evidence`, `finding_events`
- `advisory_sources`, `dependency_components`, `vulnerability_matches`
- `notification_preferences`, `notification_deliveries`
- `audit_events`, `api_credentials`

This is a starting model, not a final schema. Detailed specs must define ownership, foreign keys, indexes, retention, deletion, versioning, and tenant isolation before migrations are written.

## 5. Security design gates

Security is the product's core responsibility. These controls are prerequisites, not later polish.

### Asset authorization and scanner safety
- Require proof of control before enabling recurring or active checks. Support DNS TXT and an HTTP well-known token; consider HTML meta verification as an additional method.
- Only scan verified assets and explicitly authorized subdomains/environments.
- Use passive/read-only checks first: DNS configuration, TLS certificate posture/expiry, HTTP response/security headers, redirect behavior, and availability.
- Prevent SSRF: reject loopback, private, link-local, multicast, reserved, and cloud-metadata destinations; resolve and validate every A/AAAA answer; revalidate after redirects and immediately before connection; pin the validated destination for the request; limit redirects, response size, duration, ports, and concurrency.
- Do not let user-supplied URLs, redirects, DNS rebinding, or imported scan results expand the authorized target scope.
- Active checks must be a separate opt-in, narrowly allowlisted, rate-limited, non-destructive profile with an emergency stop. No exploit execution, credential attacks, destructive payloads, or arbitrary port scanning in the MVP.
- Run scanner egress in an isolated worker/network boundary. Treat all fetched content and scan output as untrusted input.

### Data, tenant and operational safety
- Enforce tenant authorization on every read and write; test cross-tenant access at API and database layers.
- Store secrets as hashes where possible; encrypt recoverable integration credentials with managed keys and rotation support. Never log credentials or sensitive response bodies.
- Make findings explainable: source observation, timestamp, rule/version, confidence, limitations, and reproducible evidence reference.
- A score is a prioritization aid, not proof. AI-generated summaries are advisory and cannot change scan scope, severity, or remediation state without a human action.
- Define retention, deletion, export, incident response, backup/restore, operator access, and data residency before beta collection.
- Default to no public asset visibility, no cross-customer data sharing, and no automatic remediation.

## 6. Execution phases and exit gates

### Phase 0 — Repository reconciliation and product decisions
1. Inventory current branches, code, CI, migrations, dependencies, and tests.
2. Reconcile stale `AGENTS.md` and handoff claims with the tested Rust Core evidence.
3. Mark the Discord product docs as legacy/archive candidates; do not delete them in this phase.
4. Approve the capability map, target users, MVP boundaries, and success metrics.
5. Write ADRs for Core reuse, tenancy, scanner isolation/egress, queue strategy, object storage, and deployment.

**Exit gate:** approved product scope, capability map, threat model, and ADRs; baseline checks recorded; no unresolved contradiction in contributor instructions.

### Phase 1 — Secure SaaS foundation
1. Establish workspace identity, sessions, roles, and tenant-scoped authorization.
2. Define web asset and ownership-verification contracts.
3. Add forward-only migrations for web-security domain records.
4. Implement ownership verification and asset lifecycle.
5. Add audit events and retention hooks for asset/security operations.

**Exit gate:** account/workspace and verified-asset flows work end-to-end; authorization and cross-tenant tests pass; migrations are reproducible.

### Phase 2 — Safe monitoring MVP
1. Implement an isolated read-only scanner for verified assets.
2. Add bounded DNS, TLS, HTTP headers, redirect, and availability checks.
3. Persist scan jobs, observations, evidence references, and scan status.
4. Add scheduled scans, deduplication, cancellation, retries, and quotas.
5. Add scanner-specific SSRF, DNS rebinding, redirect, timeout, and response-size tests.

**Exit gate:** only verified targets can be scanned; scanner cannot reach prohibited networks; jobs are bounded and auditable; repeated scans are deterministic enough to explain changes.

### Phase 3 — Findings and dashboard vertical slice
1. Convert observations into versioned findings with severity, confidence, evidence, and remediation.
2. Implement finding lifecycle: open, acknowledged, resolved, reopened, accepted-risk (with reason/expiry).
3. Build dashboard, asset details, finding filters, history, and evidence views.
4. Add workspace roles and access-controlled exports.

**Exit gate:** a user can verify an asset, see a real passive finding, inspect evidence, acknowledge it, and see its status/history persist.

### Phase 4 — Notifications and vulnerability intelligence
1. Add email and signed webhook notifications with per-workspace preferences.
2. Add dependency/SBOM ingestion and vulnerability-advisory matching.
3. Version advisory sources and handle corrections, withdrawals, and stale data.
4. Add notification deduplication, bounded retries, delivery audit, and suppression.

**Exit gate:** findings are not silently lost or repeatedly spammed; advisory provenance and update times are visible.

### Phase 5 — API, integrations and advanced monitoring
1. Add scoped API credentials, quotas, rotation, and revocation.
2. Add CI integration and signed webhooks.
3. Add additional low-impact security checks only after a threat model and safe test fixtures exist.
4. Add active checks only after explicit opt-in, isolated egress, abuse controls, and security review.

**Exit gate:** integrations cannot expand asset scope or bypass workspace authorization; all actions are audited and rate-limited.

### Phase 6 — Beta readiness and operations
1. Add production observability, alerting, backups, restore drills, quotas, and operator audit.
2. Complete privacy/retention/deletion/export and incident-response runbooks.
3. Run tenant-isolation, scanner abuse, load, failure-recovery, and end-to-end tests.
4. Conduct independent security review and resolve critical/high findings.
5. Release to a small opt-in beta using verified test/customer assets only after explicit approval.

**Exit gate:** operational owner, security contact, support process, rollback, data policy, restore evidence, and security review are approved. Passing CI alone is not production readiness.

## 7. First implementation milestones

The first deliverable should be deliberately small:

**Milestone A — Verified website onboarding**
- User signs in and creates a workspace.
- User adds a domain.
- SADA issues a random verification token.
- User publishes the token as DNS TXT or an HTTP well-known file.
- SADA verifies the token using a bounded, SSRF-safe request.
- Asset becomes eligible for passive monitoring.
- Audit record captures who verified what and when.

**Milestone B — First useful security scan**
- Scan verified domain for DNS, TLS, HTTP security headers, redirects, and availability.
- Persist observations with timestamps and rule versions.
- Create explainable findings with evidence references.
- Show the result in a basic dashboard.
- Re-scan and show what changed.

This proves the core product loop before adding many scanners or advanced intelligence.

## 8. Definition of Done

A feature is complete only when:
- Its approved spec and acceptance criteria exist.
- Authorization, input bounds, error behavior, audit, and retention are addressed.
- Unit and integration tests cover expected and adversarial behavior.
- Tenant isolation and failure modes are tested where relevant.
- Frontend accessibility and end-to-end flows are checked where applicable.
- Documentation, API contracts, migration notes, and status registry are updated.
- CI results are recorded from the actual commit.
- No secret, production scan, deployment, or external release is performed without separate authorization.

## 9. Baseline and future verification commands

The current Rust baseline commands are documented in `docs/engineering/QUALITY_GATES.md`. Re-run them before and after the first code changes:

```bash
RUST_MIN_STACK=67108864 cargo fmt --all -- --check
RUST_MIN_STACK=67108864 cargo clippy --workspace --all-targets --all-features -- -D warnings
RUST_MIN_STACK=67108864 cargo test --workspace
TEST_DATABASE_URL=postgres://sada:sada@127.0.0.1:5432/sada_test cargo test -p sada-database --test postgres
cargo doc --workspace --no-deps
python3 scripts/validate_repository.py
```

The PostgreSQL test command must execute against a disposable database and must not be counted as passed if tests are skipped. Frontend and scanner commands will be added to the spec after their package/test tooling is selected. Do not claim any command passed until it has actually run on the relevant commit.

## 10. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Discord assumptions leak into web domain | Wrong schema and product behavior | Capability map, domain audit, separate web migrations, legacy archive |
| SSRF or DNS rebinding in scanner | Internal network/metadata exposure | Isolated egress, strict IP validation, DNS pinning/revalidation, adversarial tests |
| Unverified asset scanning | Unauthorized probing | Ownership verification gate and explicit scope grants |
| Tenant data leakage | Severe customer impact | Tenant-scoped repository APIs, DB constraints/RLS strategy, cross-tenant tests |
| Scanner overload or abuse | Service outage or unintended traffic | Bounded jobs, per-tenant quotas, concurrency/rate limits, cancellation |
| False positives presented as facts | Customer harm and loss of trust | Evidence, confidence, explanations, correction/acceptance workflow |
| Existing Core not portable | Costly coupling/rewrite | Early code audit and explicit reuse ADR; do not force reuse |
| Overbuilding 49 legacy modules | Slow MVP and unclear product | Ship verified-asset onboarding and first passive scan first |
| AI overreach | Incorrect security decisions | AI is advisory only; deterministic rules and human-controlled state |

## 11. Open decisions requiring approval

1. Confirm the new product replaces the Discord-community product as SADA's primary direction.
2. Confirm MVP asset scope: domains/websites first, with APIs and servers added after the first milestone.
3. Confirm frontend direction: Next.js + TypeScript.
4. Confirm deployment preference and budget (Cloudflare-oriented hosting, another cloud, or self-hosted).
5. Confirm whether the first release is free/open-source, paid SaaS, or a hybrid.
6. Confirm whether source-code/repository integrations are in MVP or a later phase.
7. Name the person responsible for privacy, security response, and beta operations.

No production scanning, deployment, live customer-data collection, publishing, or destructive repository changes are included in this plan.
