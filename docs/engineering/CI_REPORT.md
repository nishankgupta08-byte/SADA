# CI report

## Report state

| Field | Value |
|---|---|
| Validated commit | `7edb4f8ac90e8dc4e6c461878c9eab5cff99d2c1` — `fix: pin uuid to the Rust 1.88 MSRV` |
| Push | Passed: `5653047..7edb4f8  main -> main` to `https://github.com/zyrixdevs/SADA.git` |
| GitHub Actions status | Passed: all four observed workflows ended with `success` on the validated commit. |
| Scope | Local checks executed during this task plus post-push GitHub Actions evidence for the exact validated commit. |
| Report date | 2026-11-29 |

Repository validator and Markdown lint exclude generated `target/` and `graphify-out/` trees; those are build or graph artifacts, not source documentation. The generated `graphify-out/` tree is untracked and was not committed.

## GitHub Actions evidence for `7edb4f8`

| Workflow file | Run | Conclusion | Job evidence |
|---|---|---|---|
| `.github/workflows/ci.yml` | [CI #46274752112](https://github.com/zyrixdevs/SADA/actions/runs/46274752112) | `success` | `Workflow and YAML validation` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752112/job/141383368587)); `Repository integrity` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752112/job/141383368783)); `Documentation quality` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752112/job/141383368829)); `Rust checks and startup smoke` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752112/job/141383368831)). |
| `.github/workflows/integration-tests.yml` | [Integration tests #46274752134](https://github.com/zyrixdevs/SADA/actions/runs/46274752134) | `success` | `PostgreSQL integration tests` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752134/job/141383368718)). |
| `.github/workflows/security.yml` | [Security checks #46274752206](https://github.com/zyrixdevs/SADA/actions/runs/46274752206) | `success` | `Secret scan` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752206/job/141383368902)); `GitHub Actions security analysis` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752206/job/141383369255)); `Secret-pattern check (values never printed)` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752206/job/141383369257)); `Dependency audit` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752206/job/141383369350)). |
| `.github/workflows/scorecard.yml` | [OpenSSF Scorecard #46274752183](https://github.com/zyrixdevs/SADA/actions/runs/46274752183) | `success` | `Scorecard analysis` — `success` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46274752183/job/141383368561)). |

The preserved `scorecard.yml` was not modified by this task. Its successful run is informational evidence and does not grant repository permissions.

## First push evidence and correction

| Item | Evidence |
|---|---|
| First pushed commit | `5653047a96655902c1972347402d45db751f042b` — `feat: implement SADA core foundation and CI gates` |
| First push result | Passed: `1d5c423..5653047  main -> main` |
| First CI run | [CI #46242415895](https://github.com/zyrixdevs/SADA/actions/runs/46242415895) — `failure`; `Rust checks and startup smoke` failed at `Run clippy with warnings denied` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46242415895/job/141281981056)). |
| First integration run | [Integration tests #46242415877](https://github.com/zyrixdevs/SADA/actions/runs/46242415877) — `failure`; `PostgreSQL integration tests` failed at `Run PostgreSQL suite; tests apply migrations` ([job](https://github.com/zyrixdevs/SADA/actions/runs/46242415877/job/141281980836)). |
| Root cause | Both failing jobs reported `uuid@1.29.3 requires rustc 1.89.0` while the workflows pin `RUSTUP_TOOLCHAIN=1.88.0`. The lockfile had resolved a dependency newer than the declared MSRV. |
| Security and Scorecard on first commit | [Security checks #46242415820](https://github.com/zyrixdevs/SADA/actions/runs/46242415820) — `success`; [OpenSSF Scorecard #46242415824](https://github.com/zyrixdevs/SADA/actions/runs/46242415824) — `success`. |
| Correction | `7edb4f8` pins `uuid = "=1.26.1"`, updates `Cargo.lock`, and records the reproducibility constraint in `docs/engineering/CI_AUDIT.md`. `cargo metadata --locked` then confirmed that no resolved package declares a `rust_version` above 1.88. |
| Verification | The four rerun links in the previous table are all `success`. No workflow was weakened and no toolchain pin was raised. |

## Passed

Executed local checks with a passing result:

| Command | Exact result |
|---|---|
| `python3 scripts/validate_repository.py` | `Repository validation passed: 49 indexed and status-tracked feature modules; 569 non-empty Markdown files; local links resolve.` External URL availability is not checked. |
| `npx --yes markdownlint-cli2@0.24.0 '**/*.md'` | `Linting: 569 files`, `Summary: 0 issues in 0 files`. |
| `/tmp/opencode/actionlint/actionlint -no-color -shellcheck= -pyflakes= .github/workflows/*.yml` | Clean syntax and expression validation for all five required workflows. |
| `zizmor --min-severity low` on the five required workflows | `No findings to report. Good job! (6 ignored, 4 suppressed)`. |
| `gitleaks dir . --redact --no-banner --exit-code 1` | `no leaks found` over 703.23 MB. |
| `gitleaks git . --redact --no-banner --exit-code 1` | `9 commits scanned`, `no leaks found` at the pre-follow-up baseline. No secret material was added by the two follow-up commits, and the final GitHub `Secret scan` and `Secret-pattern check (values never printed)` jobs both passed. |
| `pre-commit validate-config` | Passed. |
| `pre-commit run --all-files --show-diff-on-failure` | All hooks passed: whitespace, EOF, YAML, large files, merge conflicts, private keys, case conflicts, Markdown lint. |
| Tracked-file secret-pattern scan | `no tracked secret-shaped strings detected across 6 pattern families; matched values were not printed`. |
| `RUST_MIN_STACK=67108864 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo fmt --all -- --check` | Passed with no formatting diff. |
| `RUST_MIN_STACK=67108864 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 cargo clippy --workspace --all-targets --all-features -- -D warnings` | Passed with no warnings after the `uuid` pin. |
| `TEST_DATABASE_URL=postgres://sada:sada@127.0.0.1:5432/sada_test cargo test --workspace` | All targets passed: `120 passed; 0 failed`, including 8 HTTP behavior tests and 5 PostgreSQL integration tests. |
| `cargo doc --workspace --no-deps` | Passed after the `uuid` pin. |
| `cargo tree --workspace` | Passed; 652 lines of resolved dependencies printed. |
| `cargo metadata --locked --format-version 1` | Passed; no resolved package declares a `rust_version` above 1.88. |
| `cargo audit --deny warnings --file Cargo.lock --ignore RUSTSEC-2026-0459 --ignore RUSTSEC-2023-0071` | Passed after the `uuid` pin: 253 crate dependencies scanned, no remaining advisory or warning. Both ignores are explicit and documented in `security.yml`, `CI_AUDIT.md`, and `CI_ARCHITECTURE.md`. |
| `cargo build --locked --bin sada` plus loopback smoke | `/health/live` and `/health/ready` reported `status=up` with required `api` and `database` components; SIGTERM exited cleanly. |
| `git diff --check` | Clean before both commits and before the final report update. |
| `graphify update .` | Passed: 4422 nodes, 8539 edges, 468 communities rebuilt from AST extraction. SQL tree-sitter is not installed, so the SQL file contributed no graph nodes. |

The workspace test run was executed twice during the larger task. The first invocation exited 139 before producing test output; the immediate retry passed with the exact result above. No code change was needed between those two runs.

## Failed

No final local check failed and no workflow failed on the validated commit `7edb4f8`. Earlier failures were fixed before the final state:

- The first pushed commit `5653047` failed CI clippy and PostgreSQL integration because `uuid 1.29.3` required Rust 1.89 while CI pins 1.88. `7edb4f8` pinned `uuid 1.26.1`; the rerun passed.
- A local `cargo doc --workspace --no-deps` invocation with an oversized `RUST_MIN_STACK` exited 139 during the MSRV follow-up. A clean invocation without that local stack override passed, and the GitHub `Documentation quality` and `Rust checks and startup smoke` jobs passed on the final commit. No source change was needed.
- `actionlint` rejected `timeout-minutes` on reusable-workflow call jobs in `release.yml` and `scheduled-audit.yml`; those keys were removed and the final run passed.
- `cargo audit --deny warnings` found the unmaintained `chrono` advisory; the workspace moved to `time` 0.3.55 and that warning disappeared.
- Generated Markdown under `target/` and `graphify-out/` was counted by repository hygiene; both generated trees are now excluded from validator and Markdown lint inputs.

## Blocked

| Item | Status |
|---|---|
| GitHub branch protection, Actions permission defaults, secret scanning, push protection, dependency graph alerts, private vulnerability reporting, and release environment | Owner settings in GitHub; not changed by this task. They remain recommendations, not claims of enforced configuration. |
| `RUSTSEC-2026-0459` and `RUSTSEC-2023-0071` | Not treated as blockers after review. They are optional SQLx driver entries in `Cargo.lock`, and `cargo tree --workspace --target all -i <crate>` reports no reverse dependencies. The audit job ignores only these two IDs; all other advisories and warnings remain blocking. Revisit when SQLx features or versions change. |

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
- Any claim that this task deployed or published SADA.

## Final status summary

| Status | Result |
|---|---|
| Passed | Core implementation, local Rust and repository gates, both pushes, and all four observed GitHub Actions workflows on `7edb4f8`. |
| Failed | No final failure. The two first-push failures were corrected and verified. |
| Blocked | Owner-controlled GitHub settings remain outside this task. |
| Not run | Release publication, deployment, live collection, production database checks, Discord adapter checks, detection calibration, and independent approval. |
| Not applicable | Discord credentials and moderation actions, live incident data, and claims that catalogue modules are implemented. |
