# CI setup

Everything in this document is a **recommendation for the repository owner** except the checked-in workflow files. No GitHub settings, environments, secrets, or variables were changed. Do not treat any settings item as already enabled.

## Branch protection recommendation

Create or update a ruleset targeting `main`:

- Require changes to enter through a pull request.
- Require conversation resolution.
- Block force pushes and branch deletion.
- Require these exact job contexts from the final workflows: `Documentation quality`, `Workflow and YAML validation`, `Repository integrity`, `Rust checks and startup smoke`, `PostgreSQL integration tests`, `GitHub Actions security analysis`, `Secret scan`, `Dependency audit`, and `Secret-pattern check (values never printed)`.
- Keep Scorecard out of the per-pull-request required set. It runs on trusted pushes and a schedule.
- Do not require an approving review while there is only one maintainer. Add an independent approval requirement when a second maintainer is available.
- Keep a documented administrator bypass for recovery, with any use recorded.
- Do not require signed commits or linear history until the team can reliably meet those rules.

Confirm the displayed context names in the ruleset UI against the checked-in `.github/workflows/*.yml`; names come from job `name` fields.

## Secrets and variables

| Name | Needed | Notes |
|---|---|---|
| Discord bot token | Never | SADA Core must not receive, store, log, or use a Discord token. Do not add one to Actions secrets. |
| `DASHBOARD_API_KEY` | No for current tests | SADA HTTP tests generate service identities in-process. The existing Zyrix dashboard API key convention belongs to a separate application; do not silently reuse that value in SADA CI. If a future API smoke test requires a bearer key, provision a dedicated CI-only SADA service identity secret scoped to the disposable environment. |
| `TEST_DATABASE_URL` | Yes for integration | Supply a disposable PostgreSQL URL. Local example: `postgres://sada:sada@127.0.0.1:5432/sada_test`. Never point it at production. |
| `SADA_DATABASE_URL` | Only for startup smoke | Use a disposable database service if the smoke test starts the binary. `Config::from_env` accepts `DATABASE_URL` as a fallback, but builds do not need either variable. |
| `DATABASE_URL` | No | sqlx queries are runtime queries; no compile-time database is required. |
| `GITHUB_TOKEN` | Default read | Set workflow permissions to read repository contents. Scorecard's `id-token: write` is job-scoped for public result publication. |
| Release signing or publishing secrets | No | No publish or deploy is authorized. Do not create unused credentials. |

## GitHub settings owner actions

1. Enable private vulnerability reporting so the route in `SECURITY.md` works.
2. Enable secret scanning and push protection where the plan supports them; review any historical alerts privately.
3. Enable the dependency graph and Dependabot alerts, including the pinned-action and Cargo groups.
4. Set default Actions workflow permissions to read repository contents.
5. If release artifacts need an approval gate, create a protected environment with required reviewers and tag restrictions. No publishing secret is needed for the current build-only release design.
6. Confirm Scorecard result publication is intended; the workflow is unchanged and uses its job-scoped OIDC token.

These are GitHub interface actions. Committing documentation does not enable them.

## PostgreSQL CI service note

`integration-tests.yml` provides a disposable PostgreSQL service and sets `TEST_DATABASE_URL` for the test job. The workflow rejects URLs that are not local and named `sada_test`. The tests apply `migrations/0001_init.sql` through `sada_database::migrate`, create uniquely named tenants, and do not delete unrelated rows. The database is still disposable; the suite must never run against a shared or production instance. A run that prints the skip notice is not database evidence.

## Pinning policy

- Use full commit SHAs with version comments for every `uses:` action, including checkout, setup-go, markdownlint, zizmor-action, and scorecard-action.
- Review Dependabot pin bumps as code changes; grouped weekly updates are acceptable when the diff is inspected.
- Pin tool versions used by `go install`, pip, and package managers. Observed pins include markdownlint-cli2 0.24.0, pre-commit 4.3.0, actionlint 1.7.12, Gitleaks 8.30.1, and zizmor 1.31.1 with zizmor-action v0.8.0.
- Do not replace a SHA pin with a floating tag to reduce review friction.
- Keep `scorecard.yml` unchanged unless the owner explicitly revises its OIDC publication scope.

## Local reproduction

```sh
RUST_MIN_STACK=67108864 cargo fmt --all -- --check
RUST_MIN_STACK=67108864 cargo clippy --workspace --all-targets --all-features -- -D warnings
RUST_MIN_STACK=67108864 cargo test --workspace
TEST_DATABASE_URL=postgres://sada:sada@127.0.0.1:5432/sada_test cargo test -p sada-database --test postgres
cargo doc --workspace --no-deps
cargo tree --workspace
python3 scripts/validate_repository.py
```

Expected outcomes and failure meanings are in [quality gates](QUALITY_GATES.md). Test layer limits are in [testing strategy](TESTING_STRATEGY.md). Pre-push status is in [CI report](CI_REPORT.md).
