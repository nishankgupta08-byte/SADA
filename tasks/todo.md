# SADA Website Security Platform — Task List

**Plan:** [plan.md](plan.md)  
**Branch:** `planning/website-security-platform`  
**Status:** Planning only. Implementation tasks remain blocked until the product/capability map and Phase 0 exit gate are approved.

## Phase 0 — Decisions and repository reconciliation

- [ ] **T01 — Reconcile repository instructions and current-state claims**
  - Acceptance: README, PATH, AGENTS, implementation handoff, module registry, and CI docs describe one consistent, evidence-backed repository state; Discord-specific product direction is clearly labelled legacy/proposed.
  - Verify: compare every status claim against current source, tests, migrations, and CI; run `python3 scripts/validate_repository.py`.
  - Files likely touched: `AGENTS.md`, `docs/ai/IMPLEMENTATION-HANDOFF.md`, `README.md`, `PATH.md`.
  - Dependencies: None.

- [ ] **T02 — Approve product brief and capability map**
  - Acceptance: target users, MVP, non-goals, stable module IDs, dependencies, and build order are approved.
  - Verify: product review checklist completed; no capability has a circular dependency.
  - Files likely touched: `docs/website-security/CAPABILITY_MAP.md`, `docs/website-security/PRODUCT_SPEC.md`.
  - Dependencies: None; human approval required.

- [ ] **T03 — Complete current-Core reuse audit**
  - Acceptance: each Rust crate and existing migration is classified as reusable, adaptable, or legacy; Discord-specific coupling is documented with evidence.
  - Verify: baseline Rust and PostgreSQL tests execute; reuse decision cites concrete callers and tests.
  - Files likely touched: `docs/website-security/CORE_REUSE_AUDIT.md`, `docs/architecture/`.
  - Dependencies: T02.

- [ ] **T04 — Approve security threat model and architecture decisions**
  - Acceptance: asset authorization, scanner egress, SSRF/DNS rebinding controls, tenancy, evidence, retention, and operational ownership have reviewed decisions.
  - Verify: abuse-case review completed; each high-risk boundary has a test strategy and owner.
  - Files likely touched: `docs/website-security/THREAT_MODEL.md`, `docs/adr/`.
  - Dependencies: T02, T03.

**Checkpoint 0:** No feature implementation starts until T01–T04 are reviewed and the Phase 0 exit gate is met.

## Phase 1 — Identity and verified asset onboarding

- [ ] **T05 — Specify and implement workspace identity vertical slice**
  - Acceptance: users can create/access a workspace; roles are explicit; every request is authorized against workspace membership.
  - Verify: API integration tests cover unauthenticated, unauthorized, role-boundary, and cross-tenant access.
  - Files likely touched: `crates/domain/`, `crates/application/`, `crates/api/`, `migrations/`, `tests/`.
  - Dependencies: T04.

- [ ] **T06 — Add web asset schema and repository contracts**
  - Acceptance: forward-only migration adds workspace-owned assets and verification state without changing migration 0001 semantics.
  - Verify: migration applies on a clean disposable PostgreSQL database; constraints and tenant isolation are tested.
  - Files likely touched: `migrations/`, `crates/domain/`, `crates/database/`, `crates/application/`.
  - Dependencies: T05.

- [ ] **T07 — Implement DNS/HTTP ownership verification**
  - Acceptance: user can prove domain control with a random expiring token; verification is bound to workspace and exact domain.
  - Verify: tests cover valid/invalid/expired/replayed tokens, redirects, DNS changes, private IPs, and verification revocation.
  - Files likely touched: `crates/application/`, `crates/api/`, `crates/security/`, `crates/testing/`.
  - Dependencies: T06.

**Checkpoint 1:** Workspace creation and verified asset onboarding work end-to-end; no scanner can run on an unverified asset.

## Phase 2 — Safe passive monitoring

- [ ] **T08 — Specify scanner safety boundary and isolated egress**
  - Acceptance: allowlisted target rules, prohibited address ranges, DNS pinning/revalidation, redirect limits, response bounds, timeouts, concurrency, and emergency stop are specified.
  - Verify: adversarial test matrix covers SSRF, DNS rebinding, redirect chains, IPv4/IPv6, and malformed URLs.
  - Files likely touched: `docs/website-security/SCANNER_SAFETY.md`, `crates/security/`, `crates/testing/`.
  - Dependencies: T07.

- [ ] **T09 — Implement bounded passive DNS/TLS/HTTP checks**
  - Acceptance: only verified targets are checked; observations include source, time, rule version, and partial/unavailable state.
  - Verify: deterministic fixture tests and network-boundary tests pass; prohibited destinations are unreachable.
  - Files likely touched: `crates/application/`, `crates/integrations/`, `crates/security/`, `crates/domain/`, `crates/testing/`.
  - Dependencies: T08.

- [ ] **T10 — Implement scan jobs, scheduling, and cancellation**
  - Acceptance: scans are queued, deduplicated, rate-limited, cancellable, retry-bounded, and recoverable after worker restart.
  - Verify: PostgreSQL integration tests cover duplicate jobs, crash recovery, retries, quota enforcement, and tenant separation.
  - Files likely touched: `crates/application/`, `crates/database/`, `crates/core/`, `crates/observability/`.
  - Dependencies: T09.

**Checkpoint 2:** Verified website can be scanned safely and repeatedly; jobs are observable, bounded, and auditable.

## Phase 3 — Findings and dashboard

- [ ] **T11 — Implement versioned findings and evidence references**
  - Acceptance: each finding links to observations and rule version, carries severity/confidence/limitations, and supports deduplication.
  - Verify: tests cover stable finding identity, evidence access control, updates, and false-positive correction.
  - Files likely touched: `crates/domain/`, `crates/application/`, `crates/database/`, `crates/api/`, `migrations/`.
  - Dependencies: T09, T10.

- [ ] **T12 — Implement finding lifecycle and audit**
  - Acceptance: open, acknowledged, resolved, reopened, and accepted-risk transitions require authorized actors and are auditable.
  - Verify: transition, stale-version, unauthorized, and cross-tenant tests pass.
  - Files likely touched: `crates/application/`, `crates/database/`, `crates/api/`, `crates/audit/`.
  - Dependencies: T11.

- [ ] **T13 — Build frontend authentication and workspace shell**
  - Acceptance: user can sign in, switch workspaces, and see only authorized workspace assets.
  - Verify: frontend unit/component tests and Playwright auth/tenant-isolation flow pass.
  - Files likely touched: `web/`, `web/e2e/`, `web/package.json`, `docs/`.
  - Dependencies: T05.

- [ ] **T14 — Build asset, findings, and scan-history dashboard**
  - Acceptance: user can add a verified asset, start/inspect passive scans, filter findings, view evidence, and see history.
  - Verify: Playwright runs the full onboarding-to-finding journey against a test backend.
  - Files likely touched: `web/app/`, `web/components/`, `web/lib/`, `web/e2e/`.
  - Dependencies: T07, T10, T11, T12, T13.

**Checkpoint 3:** First useful product loop works from browser UI to verified asset to evidence-backed finding.

## Phase 4 — Notifications and vulnerability intelligence

- [ ] **T15 — Implement notification preferences and delivery**
  - Acceptance: email/webhook notifications are opt-in, deduplicated, signed where applicable, retry-bounded, and auditable.
  - Verify: delivery tests cover invalid destinations, replay, retries, suppression, and secret redaction.
  - Files likely touched: `crates/application/`, `crates/integrations/`, `crates/database/`, `web/`, `migrations/`.
  - Dependencies: T12, T14.

- [ ] **T16 — Implement SBOM/dependency advisory matching**
  - Acceptance: supported SBOM input is validated; advisory provenance and freshness are stored; withdrawn/corrected advisories update derived findings.
  - Verify: fixture tests cover package identity ambiguity, version ranges, stale sources, withdrawn advisories, and tenant access.
  - Files likely touched: `crates/domain/`, `crates/application/`, `crates/integrations/`, `crates/database/`, `migrations/`.
  - Dependencies: T11, T12.

## Phase 5 — Integrations and advanced capabilities

- [ ] **T17 — Add scoped API credentials and CI/webhook integration**
  - Acceptance: credentials are scoped, hashed/encrypted appropriately, revocable, rotatable, and quota-limited; integrations cannot add unverified assets.
  - Verify: API tests cover scope escalation, replay, rotation, revocation, quotas, and tenant boundaries.
  - Files likely touched: `crates/security/`, `crates/api/`, `crates/database/`, `web/`, `migrations/`.
  - Dependencies: T05, T07, T12.

- [ ] **T18 — Add advanced checks behind reviewed scan profiles**
  - Acceptance: every added check has an explicit authorization model, non-destructive behavior, rate bounds, evidence format, and rollback/disable control.
  - Verify: scanner abuse and regression suites pass; active checks remain disabled unless separately approved.
  - Files likely touched: `crates/application/`, `crates/integrations/`, `crates/security/`, `crates/testing/`, `docs/website-security/`.
  - Dependencies: T08, T09, T11.

## Phase 6 — Beta readiness

- [ ] **T19 — Complete operations, privacy, and recovery controls**
  - Acceptance: retention/deletion/export, backup/restore, monitoring, incident response, quotas, and operator access are documented and exercised.
  - Verify: restore drill and operational tabletop are recorded; deletion/export tests pass.
  - Files likely touched: `docs/operations/`, `crates/observability/`, `crates/database/`, `web/`, `.github/workflows/`.
  - Dependencies: T15, T16, T17.

- [ ] **T20 — Run independent security review and beta gate**
  - Acceptance: no unresolved critical/high security findings; all release criteria and owners are approved; beta scope is explicit and opt-in.
  - Verify: complete quality gates, tenant-isolation suite, scanner abuse suite, end-to-end tests, and review evidence on the candidate commit.
  - Files likely touched: `docs/security/`, `docs/operations/`, `docs/engineering/`, `README.md`.
  - Dependencies: T18, T19.

## Final checkpoints

- [ ] No production scanning, deployment, public release, or customer-data collection without separate explicit approval.
- [ ] Module status advances only with feature code, review, and reproducible tests.
- [ ] All test results refer to the exact commit tested; skipped tests are not counted as passes.
