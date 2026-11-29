# Quality gates

These gates define required commands and pass criteria. They do not define coverage percentages, detection-score cutoffs, vulnerability counts, or accuracy claims. A gate passes on command exit status plus the explicit conditions below.

## Commit gate

Run before requesting review when Rust, workflow, or repository content changes.

| Gate | Command | Pass criteria | Failure meaning |
|---|---|---|---|
| Format | `RUST_MIN_STACK=67108864 cargo fmt --all -- --check` | Exit 0 and no diff. | Source is not formatted under `rustfmt.toml`. |
| Lint | `RUST_MIN_STACK=67108864 cargo clippy --workspace --all-targets --all-features -- -D warnings` | Exit 0 with no warnings. | Lint findings are treated as errors by the command itself. |
| Workspace tests | `RUST_MIN_STACK=67108864 cargo test --workspace` | Exit 0 and all executed tests pass. | A unit or HTTP behavior test regressed. PostgreSQL tests may skip here; use the database command below for database evidence. |
| Database integration | `TEST_DATABASE_URL=postgres://sada:sada@127.0.0.1:5432/sada_test cargo test -p sada-database --test postgres` | Exit 0, all 5 tests execute, and no skip notice is printed. | Migration, constraint, transaction, or tenant-isolation behavior regressed, or the disposable database is not usable. |
| Documentation | `cargo doc --workspace --no-deps` | Exit 0. | Workspace documentation does not build. |
| Dependency tree | `cargo tree --workspace` | Exit 0; review output for unexpected changes. | Lockfile or workspace dependency resolution is broken. |
| Repository integrity | `python3 scripts/validate_repository.py` | Exit 0 with the repository validation message. | Catalogue parity, Markdown hygiene, final newline, trailing whitespace, or local links failed. |
| Markdown style | `npx --yes markdownlint-cli2@0.24.0 '**/*.md'` | Exit 0. | Configured Markdown rules failed. |
| Workflow files | `actionlint`; `pre-commit validate-config`; `pre-commit run check-yaml --all-files --show-diff-on-failure` | Exit 0 for each command. | Workflow syntax, pre-commit config, or YAML parsing failed. |
| Startup smoke | `ci.yml` built-binary step with `SADA_DATABASE_URL` set to the disposable service | Exit 0, live and ready reports are `up` with required components, and SIGTERM exits cleanly. | Startup, readiness, or graceful shutdown regressed. This check is recorded in the CI job, not the workspace test suite. |

Builds do not need `DATABASE_URL` because sqlx queries are runtime queries. Only the database integration command needs a disposable PostgreSQL URL.

## Merge gate

A pull request to `main` may merge only after all of the following are true:

1. Every required check from the final workflows passed on the reviewed commit. Exact job contexts: `Documentation quality`, `Workflow and YAML validation`, `Repository integrity`, `Rust checks and startup smoke`, `PostgreSQL integration tests`, `GitHub Actions security analysis`, `Secret scan`, `Dependency audit`, and `Secret-pattern check (values never printed)`. Reusable release checks add `CI checks on release ref`, `PostgreSQL tests on release ref`, and `Security checks on release ref`.
2. The PostgreSQL integration job supplied `TEST_DATABASE_URL` and did not skip the suite.
3. No job used `continue-on-error` to hide a failed step.
4. Pull-request jobs kept `contents: read` and received no Discord token, publishing credential, or production database access.
5. Scorecard remained informational; its scheduled analysis is not required for each pull request.
6. Reviewers confirmed that code, tests, docs, navigation, and the module-status registry agree. A proposal is not marked Implemented or Tested without matching behavior and test evidence.

## Release gate

Release workflow triggers are limited to a trusted `v*` tag or `workflow_dispatch`. Branch pushes do not build release artifacts. No deployment, live collection, package publish, or production action is authorized.

| Gate | Pass criteria |
|---|---|
| Source | Tag or dispatch ref resolves to the reviewed commit; no uncommitted or unverified inputs are used. |
| Merge gates | All merge gates passed on that exact commit. |
| Security | The final `cargo-audit` job passed with no blocking findings as defined by the workflow. Do not infer a count or severity without a recorded run. |
| Build and artifacts | Build completed; checksums, SBOM, and any generated artifacts match the exact revision. |
| Secrets | No Discord token, publishing key, or environment credential is exposed to pull requests. Publishing credentials are not created for this repository state. |
| Records | Workflow run, source commit, artifact digests, and rollback notes are recorded. Missing records block release. |

## Explicitly not gates

- OpenSSF Scorecard score or badge state.
- Detection accuracy or calibrated thresholds for any of the 49 proposed modules.
- Python adapter behavior; no adapter package exists in this repository.
- Discord moderation, configuration actions, consent checks, or role-hierarchy enforcement.
- Production readiness, deployment approval, or live data collection.

Run results are recorded in [CI report](CI_REPORT.md). GitHub settings remain owner actions described in [CI setup](CI_SETUP.md).
