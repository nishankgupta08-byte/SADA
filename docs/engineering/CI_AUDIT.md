# CI audit

## Scope and evidence

This audit covers workflow design and local repository facts. It is not a record of GitHub Actions runs. Run status belongs in [CI report](CI_REPORT.md) and stays Pending until a pushed run exists.

Evidence inspected from the working tree:

- `.github/workflows/ci.yml`, `security.yml`, `integration-tests.yml`, `release.yml`, `scheduled-audit.yml`, and the preserved `scorecard.yml`.
- `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`, and `migrations/0001_init.sql`.
- `crates/api/tests/http.rs` with 8 HTTP behavior tests and `crates/database/tests/postgres.rs` with 5 PostgreSQL integration tests.
- `scripts/validate_repository.py`, `.env.example`, and the existing engineering docs.
- Final workflow responsibilities: Rust checks and startup smoke in `ci.yml`, PostgreSQL integration in `integration-tests.yml`, workflow/secret/dependency checks in `security.yml`, gated artifact build in `release.yml`, and scheduled re-checks in `scheduled-audit.yml`.

## Satisfied by design

| Property | Evidence | Design result |
|---|---|---|
| Least privilege | Top-level `permissions: {}` in all six workflows; job scopes are `contents: read`, with `id-token: write` only for Scorecard publication. `release.yml` grants `contents: write` only to the disabled-by-default draft attachment job after the protected `release-publish` environment. | Pull-request jobs cannot modify repository content. Publishing scope is unreachable on pull requests and ordinary branch pushes. Scorecard keeps the OIDC permission it requires and runs only on trusted pushes or schedule. |
| Pinned actions | Checkout, setup-go, markdownlint, zizmor-action, upload-artifact, download-artifact, gh-release, and scorecard-action are pinned to full commit SHAs with version comments. | Action versions are reviewable and not floating tags. Pin bumps should arrive through reviewed Dependabot groups. |
| Concurrency | All six workflows define workflow/ref groups. `ci.yml`, `security.yml`, and `integration-tests.yml` use `cancel-in-progress: true`; `release.yml`, `scheduled-audit.yml`, and `scorecard.yml` preserve in-progress runs. | Superseded development checks are cancelled, while release and scheduled audit runs finish instead of racing with a replacement. |
| No hidden failures | No `continue-on-error` was found in the observed workflows. | A failed check blocks the job. Adding `continue-on-error` to hide a failure would break this audit result. |
| Repository hygiene | `scripts/validate_repository.py` checks module inventory parity, non-empty Markdown, final newlines, trailing whitespace, and local links. `ci.yml` also runs Markdown lint and workflow/YAML validation. | Documentation and workflow structure have deterministic gates independent of Rust code. |
| Real Rust surface | The workspace has a root `sada` package plus 17 `sada-*` members, `Cargo.lock`, and a checked-in initial migration. | Rust checks are application checks, not placeholders. Runtime sqlx queries mean builds need no `DATABASE_URL`. |
| Real test evidence | HTTP tests use the assembled router and in-memory store; PostgreSQL tests use a disposable database and apply migrations through `sada_database::migrate`. | HTTP behavior and database semantics are separate evidence sets. |
| Secret boundary | `.env.example` contains only SADA configuration. No Discord token appears in the inspected files. | SADA Core has no Discord credential path. A Discord bot token must never be added to SADA CI. |
| Dependency audit scope | `security.yml` runs `cargo audit --deny warnings --file Cargo.lock` with two explicit ignores: `RUSTSEC-2026-0459` and `RUSTSEC-2023-0071`. Both crates are optional SQLx driver entries in `Cargo.lock` but are absent from the workspace build graph; `cargo tree --workspace --target all -i <crate>` reports no reverse dependencies for either. | Every other advisory or warning still fails the job. The exceptions are visible in the workflow and must be revisited when SQLx features or versions change. |
| Release boundary | `release.yml` accepts only `v*` tags or explicit dispatch, validates the ref against `main`, runs all merge checks, then builds a binary, SBOM, and checksums. Attachment is disabled unless an owner-enabled variable and protected environment both apply, and even then creates only a draft release. | No package publish, deployment, live collection, or production action is authorized by CI. |

## Resolved before commit

| Property | Verified result |
|---|---|
| Job timeouts | Executable jobs in `ci.yml`, `security.yml`, `integration-tests.yml`, `release.yml`, and `scheduled-audit.yml` declare explicit timeouts from 10 to 45 minutes. Reusable-call jobs in `release.yml` and `scheduled-audit.yml` cannot declare `timeout-minutes`; their timeouts come from the called `ci.yml`, `integration-tests.yml`, and `security.yml` workflows. The preserved `scorecard.yml` remains unchanged and has no timeout; it is informational and outside the new workflow set. |
| Workflow files | The final files contain the Rust checks, startup smoke, PostgreSQL service, `cargo-audit`, release artifact steps, and scheduled checks described in [CI architecture](CI_ARCHITECTURE.md). |
| Toolchain reproducibility | Cargo manifests declare `rust-version = "1.88"`. CI sets `RUSTUP_TOOLCHAIN=1.88.0` and installs that toolchain with `rustfmt` and `clippy`; local `rust-toolchain.toml` chooses `stable` with the same components for development. `uuid` is pinned to `=1.26.1`, the newest release that supports Rust 1.88; `cargo metadata --locked` confirms no resolved package declares a higher `rust_version`. |
| Required check names | Use the exact job contexts in [CI setup](CI_SETUP.md): `Documentation quality`, `Workflow and YAML validation`, `Repository integrity`, `Rust checks and startup smoke`, `PostgreSQL integration tests`, `GitHub Actions security analysis`, `Secret scan`, `Dependency audit`, and `Secret-pattern check (values never printed)`. |

## Needs GitHub owner action in settings

| Setting | Action | Status |
|---|---|---|
| Branch ruleset for `main` | Require pull requests, the final required checks, conversation resolution, and block force pushes or deletion. | Recommendation only; not changed by this task. |
| Actions permissions | Set default `GITHUB_TOKEN` permissions to read repository contents. Keep Scorecard OIDC publication narrowly scoped. | Recommendation only; not changed by this task. |
| Private vulnerability reporting | Enable it so `SECURITY.md` has a private intake route. | Recommendation only; not changed by this task. |
| Secret scanning and push protection | Enable where the repository plan supports it. Gitleaks in CI is additional coverage. | Recommendation only; not changed by this task. |
| Dependency graph and Dependabot alerts | Enable for workflow, Cargo, and future Python dependency manifests. | Recommendation only; not changed by this task. |
| Release environment | If release artifacts require an approval gate, create a protected environment with reviewers and tag restrictions. Do not create publishing credentials now. | Recommendation only; not changed by this task. |

## Audit conclusion

The final workflow files meet the stated least-privilege, pinning, separation, secret-boundary, timeout, and no-hidden-failure properties. The preserved Scorecard workflow is the only job without an explicit timeout and remains informational. GitHub settings remain owner actions. No Actions result is claimed here; see [CI report](CI_REPORT.md) for run status after push.
