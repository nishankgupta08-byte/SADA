# CI/CD strategy

## Implemented application and repository checks

The active workflows are:

- `.github/workflows/ci.yml`: Markdown lint, documentation/index/status/link integrity, actionlint, YAML parsing, pre-commit configuration validation, Rust formatting, Clippy, workspace tests, documentation build, dependency tree review, and binary startup/health smoke checks.
- `.github/workflows/integration-tests.yml`: disposable PostgreSQL service, checked-in migrations, the real `crates/database/tests/postgres.rs` suite, and workspace tests with `TEST_DATABASE_URL` set.
- `.github/workflows/security.yml`: Gitleaks over files and history, zizmor workflow analysis, and a real `cargo audit` dependency check.
- `.github/workflows/scheduled-audit.yml`: scheduled dependency/security and repository validation.
- `.github/workflows/release.yml`: trusted `v*` tag or manual dispatch, full verification, release binary, checksums, and SBOM artifacts. Publishing is disabled by default and requires explicit owner approval and configuration.
- `.github/workflows/scorecard.yml`: OpenSSF Scorecard on pushes to `main` and weekly on the default branch, using job-scoped GitHub OIDC.

Rust jobs set `RUST_MIN_STACK=67108864`, `CARGO_INCREMENTAL=0`, and `CARGO_BUILD_JOBS=1`. `Cargo.lock` is committed and reviewed. Runtime `sqlx` queries keep builds independent of a live `DATABASE_URL`; only integration jobs provide PostgreSQL. All GitHub Actions are pinned to full commit SHAs and commented with verified release names. CI and security checks use read-only permissions. Scorecard gets only the OIDC permission it requires and never runs on pull requests. There is no external-link availability gate because remote sites can rate-limit or fail temporarily; the local validator checks repository-relative links only.

### Rust SADA Core

Implemented checks cover deterministic domain behavior, HTTP auth/scope/signature/idempotency/error behavior, ingest-to-incident-to-audit effects, tenant isolation, auditable transition/revocation paths, and buildability. Dependency audit is real, not a placeholder. Platform-specific release builds remain limited to the configured release workflow targets.

### Python Zyrix adapter

No SADA adapter package exists in this repository. When it is introduced, configure a Python-version matrix from the supported interpreter policy, Ruff format/lint, type checking, unit/integration tests, dependency auditing, and packaging verification. The adapter alone receives Discord credentials; do not put credentials in build jobs or SADA Core.

### Database

Implemented checks use a disposable PostgreSQL service and the checked-in migration. They prove schema creation, constraints, append-only audit enforcement, atomic commit rollback, idempotency conflict handling, tenant isolation, and repository persistence. Backup/restore, prior-schema upgrade, and production migration exercises remain operational gates, not CI claims.

## Gated release pipeline

The release workflow may run only from an approved `v*` tag or explicit workflow dispatch. It verifies the exact source revision, runs the full test/database/security checks, builds the binary, generates checksums and an SBOM from `cargo metadata`, and uploads artifacts. Publishing is disabled by default; enabling it requires owner configuration, a protected environment, and a separate explicit decision. Publishing keys must never be available to pull-request workflows. If a signing or publishing credential is compromised, disable the environment, revoke/rotate credentials, and publish corrected artifacts with a new version.

No deployment workflow, container image, package publication, live collection, or release credential is configured in this repository. CD remains intentionally deferred until operator ownership and authorization exist.
