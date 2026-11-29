# Testing strategy

## Current surface

The repository now has a real Rust foundation: a root `sada` package plus 17 `sada-*` workspace members, `Cargo.lock`, `migrations/0001_init.sql`, and checked-in lint formatting config. The HTTP suite has 8 tests in `crates/api/tests/http.rs`. The database suite has 5 tests in `crates/database/tests/postgres.rs`. sqlx queries run at runtime, so builds do not require `DATABASE_URL`.

## Layers

| Layer | Source | What it proves | Local command | Failure meaning |
|---|---|---|---|---|
| Unit and domain | `#[test]` cases across `domain`, `core`, `security`, `detection`, `audit`, `policy`, `events`, `risk`, `incidents`, `evidence`, `observability`, and `integrations`. | Deterministic validation, hashing, scope handling, audit-chain verification, retry behavior, scoring helpers, policy rules, and configuration redaction. | `RUST_MIN_STACK=67108864 cargo test --workspace` | A contract or pure-logic regression. No external service is needed to diagnose it. |
| HTTP behavior | `crates/api/tests/http.rs`, 8 tests using the assembled axum router and `MemoryStore`. | Routing, middleware, authentication, signatures, safe errors, idempotency, tenant scoping, lifecycle writes, and metrics/health output. | `RUST_MIN_STACK=67108864 cargo test -p sada-api --test http` | The API contract or application wiring regressed. It does not imply a PostgreSQL failure. |
| PostgreSQL integration | `crates/database/tests/postgres.rs`, 5 tests against a disposable database. | Real migrations, constraints, append-only audit behavior, transactional commit and rollback, tenant isolation, and idempotency under PostgreSQL. | `TEST_DATABASE_URL=postgres://sada:sada@127.0.0.1:5432/sada_test cargo test -p sada-database --test postgres` | Schema, repository, or transaction semantics regressed. A skipped run is not evidence. |
| Startup smoke | `ci.yml`, built `sada` binary against the disposable CI PostgreSQL service. | The binary starts, `/health/live` and `/health/ready` report `up` with required components, and SIGTERM produces a clean exit. | Run through `ci.yml`; reproduce locally with a disposable `SADA_DATABASE_URL` and the built binary. | Startup, readiness, or graceful-shutdown wiring regressed. HTTP unit tests do not replace this evidence. |
| Security | Workflow scanners: zizmor, Gitleaks, tracked-file secret-pattern check, and `cargo-audit`; Scorecard is separate and informational. | Workflow hazards, credential patterns in files/history, and known advisories in resolved dependencies. | Run through `security.yml`; do not claim a local result unless the pinned tools were actually installed and run. | A workflow, secret, or dependency finding blocks the relevant job. Scanners do not prove absence of all vulnerabilities. |
| Documentation and workflow | `scripts/validate_repository.py`, Markdown lint, actionlint, pre-commit YAML validation. | Module index parity, internal links, Markdown hygiene, workflow syntax, and YAML parseability. | `python3 scripts/validate_repository.py`; `npx --yes markdownlint-cli2@0.24.0 '**/*.md'`; `actionlint`; `pre-commit run check-yaml --all-files --show-diff-on-failure` | Repository structure or automation quality regressed. These checks do not validate application behavior. |

## HTTP behavior tests

| Test | What it proves |
|---|---|
| `health_ready_and_metrics_report_real_process_state` | `/health/live`, `/health/ready`, and `/metrics` return versioned envelope data and process-backed counters. |
| `authentication_rejects_missing_malformed_unknown_revoked_and_unscoped_callers` | Missing, malformed, unknown, revoked, and unscoped credentials are rejected with distinct safe error codes and no secret leakage. |
| `signed_requests_are_bound_to_method_path_timestamp_and_body` | Signed requests fail when method, path, body, or timestamp is changed or stale. |
| `ingest_creates_assessment_incident_notification_and_verifiable_audit_chain` | Ingest creates assessment, incident, notification, and audit records; stored and served audit chains verify. |
| `idempotent_replays_return_the_original_result_and_conflicts_are_rejected` | Replay returns the original result without a second event; changed body under the same key returns a conflict. |
| `rate_limit_and_bad_payload_produce_safe_error_envelopes` | Rate limits return a bounded error with `Retry-After`; malformed JSON returns a non-retryable validation error. |
| `write_read_transition_and_revoke_routes_are_tenant_scoped` | Incident transitions, notification acknowledgement, intelligence revoke, and evidence access stay inside the tenant boundary. |
| `policy_changes_require_current_version_and_reject_cross_tenant_writes` | Policy updates require the current version and reject cross-tenant writes with safe errors. |

## PostgreSQL integration tests

| Test | What it proves |
|---|---|
| `connectivity_and_migrations_create_the_expected_schema` | Migrations apply, `_sqlx_migrations` records success, expected tables exist, and tenant readback works. |
| `schema_constraints_reject_invalid_rows_and_audit_mutation` | Secret hash format, foreign keys, and the append-only audit trigger reject invalid writes. |
| `ingest_commit_is_atomic_and_tenant_scoped` | A successful commit persists event, assessment, incident, notification, audit, and idempotency records only for the owning tenant. |
| `idempotency_conflict_does_not_persist_a_second_event` | A changed body under the same idempotency key conflicts and leaves one event row. |
| `failed_commit_rolls_back_event_and_assessment` | A forced foreign-key failure rolls back earlier writes in the same transaction. |

## How to run locally

```sh
RUST_MIN_STACK=67108864 cargo fmt --all -- --check
RUST_MIN_STACK=67108864 cargo clippy --workspace --all-targets --all-features -- -D warnings
RUST_MIN_STACK=67108864 cargo test --workspace
TEST_DATABASE_URL=postgres://sada:sada@127.0.0.1:5432/sada_test cargo test -p sada-database --test postgres
cargo doc --workspace --no-deps
cargo tree --workspace
python3 scripts/validate_repository.py
```

`cargo test --workspace` runs the PostgreSQL tests only when `TEST_DATABASE_URL` is set. Without it they print a skip notice and return, so the workspace suite alone is not database evidence. CI integration runs must supply a disposable `TEST_DATABASE_URL` and must not report a skip as a pass.

## Explicit limits

- Detection scores are produced by fixture-driven helpers. No accuracy, precision, recall, false-positive rate, or production threshold is calibrated by these tests.
- Audit records and the append-only trigger are tamper-evident, not tamper-proof. A database or infrastructure operator with sufficient privilege can still alter storage or re-create a chain; no external anchoring or signing is proven here.
- SADA Core has no Discord token and no ban, kick, timeout, message-deletion, role-change, or other Discord moderation/configuration authority. Tests never call Discord.
- The adapter that would own Discord credentials and local enforcement is not part of this repository. No adapter contract, consent recheck, role-hierarchy check, or outage-isolation behavior is proven here.
- HTTP tests use `MemoryStore`. They do not prove PostgreSQL constraints, transaction rollback, or concurrent database behavior.
- Local workspace tests do not prove release packaging, deployment safety, production readiness, or live collection behavior.
- Gitleaks and `cargo-audit` detect known patterns and advisories. A clean result is not proof that no vulnerability exists.
- Scorecard measures repository posture on trusted events. It does not certify the Rust application or any feature module.
- No real member data, private evidence, or production database is used in CI. Feature modules remain proposals unless separate code and test evidence exists.

## Failure handling

A failed unit, HTTP, or database test blocks merge until the cause is fixed and the exact command is rerun. A skipped database test is not a pass. A failed security scan requires review and either a fix or a documented false-positive decision; it must not be hidden with `continue-on-error`. See [quality gates](QUALITY_GATES.md) for the required outcomes.
