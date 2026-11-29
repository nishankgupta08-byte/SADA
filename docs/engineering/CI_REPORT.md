# CI report

## Report state

| Field | Value |
|---|---|
| Validated commit | `PENDING — commit to main in progress` |
| Push | `PENDING — push to origin/main in progress` |
| Workflow run URLs | `PENDING — populate after push` |
| GitHub Actions status | `PENDING — no run is claimed until the pushed commit is observed` |
| Scope | Local checks actually executed on the final working tree plus post-push Actions evidence |

Repository validator and Markdown lint exclude generated `target/` and `graphify-out/` trees; those are build or graph artifacts, not source documentation.

## Passed

Executed local checks with a passing result:

| Command | Exact result |
|---|---|
| `python3 scripts/validate_repository.py` | `Repository validation passed: 49 indexed and status-tracked feature modules; 569 non-empty Markdown files; local links resolve.` External URL availability is not checked. |
| `npx --yes markdownlint-cli2@0.24.0 '**/*.md'` | `Linting: 569 files`, `Summary: 0 issues in 0 files`. |
| `/tmp/opencode/actionlint/actionlint -no-color -shellcheck= -pyflakes= .github/workflows/*.yml` | Clean syntax and expression validation for all five required workflows. |
| `zizmor --min-severity low` on the five required workflows | `No findings to report. Good job! (6 ignored, 4 suppressed)`. |
| `gitleaks dir . --redact --no-banner --exit-code 1` | `no leaks found` over 703.23 MB. |
| `gitleaks git . --redact --no-banner --exit-code 1` | `9 commits scanned`, `no leaks found`. |
| `pre-commit validate-config` | Passed. |
| `pre-commit run --all-files --show-diff-on-failure` | All hooks passed: whitespace, EOF, YAML, large files, merge conflicts, private keys, case conflicts, Markdown lint. |
| Tracked-file secret-pattern scan | `no tracked secret-shaped strings detected across 6 pattern families; matched values were not printed`. |
| `RUST_MIN_STACK=67108864 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo fmt --all -- --check` | Passed with no formatting diff. |
| `RUST_MIN_STACK=67108864 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo clippy --workspace --all-targets --all-features -- -D warnings` | Passed with no warnings. |
| `TEST_DATABASE_URL=postgres://sada:sada@127.0.0.1:5432/sada_test cargo test --workspace` | All targets passed: `120 passed; 0 failed`, including 8 HTTP behavior tests and 5 PostgreSQL integration tests. |
| `cargo doc --workspace --no-deps` | Passed. |
| `cargo tree --workspace` | Passed; 652 lines of resolved dependencies printed. |
| `cargo audit --deny warnings --file Cargo.lock --ignore RUSTSEC-2026-0459 --ignore RUSTSEC-2023-0071` | Passed: 253 crate dependencies scanned, no remaining advisory or warning. Both ignores are explicit and documented in `security.yml`, `CI_AUDIT.md`, and `CI_ARCHITECTURE.md`. |
| `cargo build --locked --bin sada` plus loopback smoke | `/health/live` and `/health/ready` reported `status=up` with required `api` and `database` components; SIGTERM exited cleanly. |
| `git diff --check` | Clean. |
| `graphify update .` | Passed: 4422 nodes, 8539 edges, 468 communities rebuilt from AST extraction. SQL tree-sitter is not installed, so the SQL file contributed no graph nodes. |

The workspace test run was executed twice during the larger task. The first invocation exited 139 before producing test output; the immediate retry passed with the exact result above. No code change was needed between those two runs.

## Failed

No final local check failed. Earlier failures were fixed before the final run:

- `actionlint` rejected `timeout-minutes` on reusable-workflow call jobs in `release.yml` and `scheduled-audit.yml`; those keys were removed and the final run passed.
- `cargo audit --deny warnings` found the unmaintained `chrono` advisory; the workspace moved to `time` 0.3.55 and that warning disappeared.
- Generated Markdown under `target/` and `graphify-out/` was counted by repository hygiene; both generated trees are now excluded from validator and Markdown lint inputs.

## Blocked

| Item | Status |
|---|---|
| GitHub Actions conclusions | Blocked until the reviewed commit is pushed and its runs are observed. |
| GitHub branch protection, Actions permission defaults, secret scanning, push protection, dependency graph alerts, private vulnerability reporting, and release environment | Owner settings in GitHub; not changed by this task. |
| `RUSTSEC-2026-0459` and `RUSTSEC-2023-0071` | Present as optional SQLx driver entries in `Cargo.lock`, but `cargo tree --workspace --target all -i <crate>` reports no reverse dependencies. The audit job ignores only these two IDs; all other advisories and warnings remain blocking. Revisit when SQLx features or versions change. |

## Not run

| Check or command | Status |
|---|---|
| Release artifact build, checksums, SBOM, and draft attachment on a `v*` tag | Not run. No tag, dispatch, or publish was authorized. |
| Deployment, live collection, package publish, and production database checks | Not run and not applicable to this task. |
| Python Zyrix adapter, Discord bot, and Discord moderation checks | Not run; no adapter package exists in SADA and no Discord token is used. |
| Detection accuracy calibration, validated thresholds, and global punishment evidence | Not run; the implemented scoring is deterministic and uncalibrated. |
| Independent review approval | Not run; the repository has one maintainer. |

## Not applicable

- Discord bot token use in SADA, Discord moderation actions, or live member data.
- Real incident data, production evidence stores, and external collectors.
- Any claim that 49 catalogue modules are implemented; all remain specifications in `docs/MODULE_STATUS.md`.

## Post-push fill-in table

| Field | Value |
|---|---|
| Commit SHA | `PENDING` |
| Push ref | `PENDING` |
| `ci.yml` run URL and conclusion | `PENDING` |
| `integration-tests.yml` run URL and conclusion | `PENDING` |
| `security.yml` run URL and conclusion | `PENDING` |
| `scorecard.yml` run URL and conclusion | `PENDING` |
| Overall Actions result | `PENDING` |
