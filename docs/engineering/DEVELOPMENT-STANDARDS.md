# Development standards

## Current maturity

The repository has a foundational Rust workspace, production-shaped APIs, a PostgreSQL migration, application tests, and repository tooling. It also has 49 proposed feature specifications. There is no Python adapter package, deployed service, feature-module implementation, or deployment artifact. Do not create fake source files or claim an unrun build/test passed.

## Local setup and checks

Requirements: Git, Python 3.10+, Node.js/npm, Rust 1.88 through `rust-toolchain.toml`, and optionally pre-commit and PostgreSQL for integration tests.

```sh
python3 scripts/validate_repository.py
npx --yes markdownlint-cli2@0.24.0 '**/*.md'
RUST_MIN_STACK=67108864 cargo fmt --all -- --check
RUST_MIN_STACK=67108864 cargo clippy --workspace --all-targets --all-features -- -D warnings
RUST_MIN_STACK=67108864 cargo test --workspace
RUST_MIN_STACK=67108864 cargo doc --workspace --no-deps
python3 -m venv .venv-dev
. .venv-dev/bin/activate
python -m pip install pre-commit==4.3.0
pre-commit install
pre-commit run --all-files
```

For PostgreSQL integration, set `TEST_DATABASE_URL` to a disposable database and run `cargo test -p sada-database --test postgres`. Never point it at production. For changes under `.github/workflows/`, install the pinned versions described in [CI/CD strategy](CI-CD-STRATEGY.md) and run `actionlint` and `zizmor`. Pre-commit hooks are convenience checks; CI is the independent gate.

## Style and review

Use UTF-8, LF newlines, final newlines, no trailing whitespace, and spaces according to `.editorconfig`. Markdown uses the root markdownlint configuration. YAML must parse. Keep links relative when they point inside the repository. Use Conventional Commit subjects and focused pull requests.

Documentation must label facts, proposals, future implementation, and unresolved policy. Keep the shared event, evidence, identity, case, error, idempotency, and audit standards canonical. Do not assert test evidence or algorithm accuracy without actual validation.

## Security boundary for future changes

SADA Core never receives a Discord bot token and never executes Discord moderation/configuration actions. Only Zyrix's Python adapter holds Discord credentials and performs a local action after rechecking guild consent, current case revision, membership, actor/bot permissions, role hierarchy, and exceptions. Local moderation and AntiNuke must continue if SADA is unavailable. Keep pull-request CI read-only, avoid real member data, and report vulnerabilities privately as described in [SECURITY.md](../../SECURITY.md).

## Future implementation conventions

Rust workspace/package structure, supported toolchain, test fixtures, and the committed dependency lockfile are established. Feature work must follow the shared contracts and add feature-specific evidence. The Python adapter still requires approved package structure, supported interpreter policy, and operations ownership before its checks become active. Current checks are listed in [CI/CD strategy](CI-CD-STRATEGY.md).
