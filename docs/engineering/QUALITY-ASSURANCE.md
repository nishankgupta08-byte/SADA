# Quality assurance

## Checks that apply now

| Check | Command or workflow | What it establishes |
|---|---|---|
| Markdown structure/format | `npx --yes markdownlint-cli2@0.24.0 '**/*.md'` | Configured Markdown rules, including heading hierarchy, blank lines, list/code-fence formatting, and whitespace conventions. |
| Repository integrity | `python3 scripts/validate_repository.py` | 49-module index/directory/status parity, unique identifiers, README implementation-status wording, non-empty Markdown, final newline, trailing whitespace, and internal links. |
| YAML and hook configuration | `pre-commit validate-config`; `pre-commit run check-yaml --all-files` | Pre-commit config parses and tracked YAML files parse. |
| Workflow syntax | `actionlint` | GitHub Actions workflow structure and expression issues. |
| Workflow security | zizmor | Common workflow security hazards and unsafe patterns. |
| Secret scan | Gitleaks over repository history and working tree | Detects supported credential patterns; false positives require safe review. |
| Supply-chain posture | OpenSSF Scorecard on default branch | Evaluates repository configuration and practices; does not certify the SADA application. |
| Rust formatting | `RUST_MIN_STACK=67108864 cargo fmt --all -- --check` | Every Rust source file matches the checked-in `rustfmt.toml`. |
| Rust lint | `RUST_MIN_STACK=67108864 cargo clippy --workspace --all-targets --all-features -- -D warnings` | Workspace targets compile without Clippy warnings. |
| Rust tests | `RUST_MIN_STACK=67108864 cargo test --workspace` | Unit and HTTP behavior tests pass without external services. |
| PostgreSQL integration | `TEST_DATABASE_URL=... cargo test -p sada-database --test postgres` | Migrations, constraints, atomic rollback, idempotency conflict, and tenant isolation pass against a disposable database. |
| Dependency audit | `cargo audit` in the security workflow | Checked-in dependencies have no advisory findings known to the installed RustSec database. |

External link reachability is not a required check because external sites rate-limit, redirect, or become temporarily unavailable. Local links are checked without relying on network availability.

## What these checks do not establish

They do not prove that a threat-detection design is accurate, an API is secure in production, a license is legally sufficient for every use, a deployment is safe, a secret has never existed, or any of the 49 feature modules works. The Rust Core and foundation tests exist; the Python Zyrix adapter, Discord actions, deployment, and live collection do not.

## Additional required checks for feature modules and operations

Feature work must add deterministic unit/property tests, API/event contract tests, adversarial and false-positive tests, retry/replay and outage tests, and migration/backup/restore exercises where schema changes are involved. Use synthetic Discord fixtures and mocked actions; never exercise real moderation in CI. Require a security review for identity, evidence, cross-server sharing, operator access, or local enforcement interfaces. Foundation tests do not substitute for feature-specific evidence. See [CI/CD strategy](CI-CD-STRATEGY.md) and [module status registry](../MODULE_STATUS.md).
