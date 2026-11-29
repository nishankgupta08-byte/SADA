# CI architecture

CI is split by failure domain: repository hygiene, Rust correctness, database semantics, security scanning, scheduled posture checks, and release packaging. Each workflow has its own trigger and the minimum permissions needed for its job. This avoids rerunning the full Rust suite for documentation changes and keeps privileged release paths away from pull requests.

`scorecard.yml` remains unchanged. The other workflows in this map describe the final checked-in `.github/workflows/*.yml` files; the reusable inputs accept a verified ref for release and scheduled runs.

## Workflow map

| Workflow | Triggers | Permissions | Inputs | Outputs and evidence | Responsibility |
|---|---|---|---|---|---|
| `ci.yml` | Pull requests to `main`, pushes to `main`, `workflow_dispatch`, and `workflow_call` with an optional verified ref. | Top-level `permissions: {}`; jobs use `contents: read`. | Markdown, workflow YAML, repository catalogue, Rust sources, `Cargo.lock`, toolchain and lint config, and a disposable PostgreSQL service used only by the startup smoke. | Job conclusions for `Documentation quality`, `Workflow and YAML validation`, `Repository integrity`, and `Rust checks and startup smoke`. | Fast deterministic checks on every change. Builds need no `DATABASE_URL` because sqlx queries are runtime queries. The smoke test uses `SADA_DATABASE_URL` against the disposable service and verifies live/readiness and clean SIGTERM shutdown. No Discord credentials or Discord actions. |
| `integration-tests.yml` | Pull requests to `main`, pushes to `main`, `workflow_dispatch`, and `workflow_call` with an optional verified ref. | Top-level `permissions: {}`; the job uses `contents: read`. | Rust sources, `migrations/0001_init.sql`, and a disposable PostgreSQL service exposing `TEST_DATABASE_URL`. | Job conclusion for `PostgreSQL integration tests`, including a guard that rejects skips and zero passing tests. | Proves migrations, constraints, atomic commits, tenant isolation, and idempotency against PostgreSQL. Kept separate so ordinary Rust checks do not depend on database semantics. |
| `security.yml` | Pull requests to `main`, pushes to `main`, `workflow_dispatch`, and `workflow_call` with an optional verified ref. | Top-level `permissions: {}`; jobs use `contents: read`. | Working tree, full Git history, workflow files, tracked files, and `Cargo.lock`. | Job conclusions for `GitHub Actions security analysis`, `Secret scan`, `Dependency audit`, and `Secret-pattern check (values never printed)`. | zizmor checks workflow hazards; Gitleaks checks files and history; tracked-file pattern checks report paths without values; the SHA-256-verified `cargo-audit` 0.23.0 release binary checks resolved Rust dependencies. No Discord token is present or expected. |
| `scheduled-audit.yml` | Weekly schedule and `workflow_dispatch`. | Top-level `permissions: {}`; called jobs use `contents: read`. | Current default branch, lockfile, workflow files, and Rust sources. | Scheduled conclusions for `Scheduled security audit` and `Scheduled repository validation`. | Re-checks dependencies, workflow posture, repository integrity, and Rust tests when code is not changing. Not a merge gate. |
| `release.yml` | Trusted `v*` tag pushes and explicit `workflow_dispatch`. No branch-push trigger. | Top-level `permissions: {}`; verification jobs use `contents: read`, and the disabled-by-default draft attachment job gets `contents: write` only inside the protected `release-publish` environment. | Reviewed tag or dispatched ref, `Cargo.lock`, source tree, and all merge-gate results. | Build artifacts, checksums, SBOM, and run logs for `Validate approved release ref`, `CI checks on release ref`, `PostgreSQL tests on release ref`, `Security checks on release ref`, and `Build release artifacts`. | Produces verifiable release material from an approved revision on `main`. No package publish, deployment, or live collection. Release permissions never apply to pull requests. |
| `scorecard.yml` | Pushes to `main` and a weekly schedule. Unchanged. | `contents: read` and `id-token: write` for public result publication. | Default-branch repository state. | Published Scorecard analysis using the job-scoped OIDC token. | Repository posture signal only. It is not a per-pull-request gate and does not certify the application. |

## Why checks are split

- **Documentation and Rust are independent.** A Markdown or workflow error should not require a full workspace build, and a Rust regression should not be hidden by documentation noise.
- **Builds and database tests have different dependencies.** `cargo fmt`, `clippy`, `test`, `doc`, and `tree` run without a compile-time database. Only the integration workflow supplies `TEST_DATABASE_URL` to tests; the CI smoke job uses a separate disposable `SADA_DATABASE_URL` service only after the binary is built.
- **HTTP behavior and persistence are different evidence.** The HTTP suite uses the assembled router with an in-memory store. The PostgreSQL suite proves schema and transaction behavior. Passing one does not replace the other.
- **Security tooling has different scopes.** Workflow analysis reads workflow files, Gitleaks reads history, and `cargo-audit` reads the lockfile. Keeping them in separate jobs makes failures attributable and permissions reviewable.
- **Dependency audit exceptions are explicit.** `cargo audit --deny warnings --file Cargo.lock` ignores only `RUSTSEC-2026-0459` and `RUSTSEC-2023-0071`, both optional SQLx driver entries absent from the workspace build graph. All other advisories and warnings remain blocking, and the exceptions must be reviewed when SQLx changes.
- **Scheduled audits are not merge gates.** They detect newly published advisories and configuration drift without blocking unrelated pull requests.
- **Release is a separate trust boundary.** Only tag or dispatch triggers can build release artifacts. Publishing and deployment are not authorized in this repository state.
- **Scorecard is informational.** It runs on trusted events and reports repository posture; it does not replace code, secret, or dependency checks.

## Data boundaries

- No Discord bot token, real member data, real incidents, or moderation action is used by any workflow.
- SADA Core has no Discord moderation or configuration authority. Tests use synthetic identities and disposable stores.
- CI-only credentials, if a future smoke test needs them, must be SADA service identities scoped to the disposable environment. The existing `DASHBOARD_API_KEY` convention belongs to the separate Zyrix dashboard and must not be silently reused.
- Artifacts contain build outputs and release metadata only. They do not include database dumps, private evidence, or credentials.

## Relationship to other documents

- Audit of these properties: [CI audit](CI_AUDIT.md).
- Test layers and limits: [Testing strategy](TESTING_STRATEGY.md).
- Required commands and outcomes: [Quality gates](QUALITY_GATES.md).
- Owner setup and local reproduction: [CI setup](CI_SETUP.md).
- Pre-push status: [CI report](CI_REPORT.md).
