# Engineering documentation

SADA has a **foundational, tested Rust Core** plus repository governance documentation. CI builds and tests the Rust service, runs PostgreSQL integration tests, audits dependencies and workflows, and validates Markdown, module inventory, local links, YAML, and GitHub Actions security. The Python adapter, feature modules, deployment, and live collection remain outside this maturity level.

- [Development standards](DEVELOPMENT-STANDARDS.md) — contribution workflow, tooling, and security expectations.
- [CI/CD strategy](CI-CD-STRATEGY.md) — implemented application checks and gated release pipeline.
- [CI architecture](CI_ARCHITECTURE.md) — workflow responsibilities and boundaries.
- [CI audit](CI_AUDIT.md) — evidence-backed workflow property review.
- [Testing strategy](TESTING_STRATEGY.md) — test layers and what each proves.
- [Quality gates](QUALITY_GATES.md) — required commands and pass criteria.
- [CI setup](CI_SETUP.md) — owner actions, required checks, and local reproduction.
- [CI report](CI_REPORT.md) — actual check results for the current revision.
- [GitHub repository setup](GITHUB-REPOSITORY-SETUP.md) — owner actions for security features, branch controls, and Actions permissions.
- [Release process](RELEASE-PROCESS.md) — current no-release state and gated release procedure.
- [Quality assurance](QUALITY-ASSURANCE.md) — current checks, commands, and coverage boundaries.
- [Third-party notices](THIRD-PARTY-NOTICES.md) — licenses for adopted policy text and tooling.

Feature architecture remains proposed. Review [the 49-module catalogue](../README.md), [module status registry](../MODULE_STATUS.md), [shared architecture](../system-architecture/README.md), and [open decisions](../implementation-roadmap/06-open-questions-and-decisions.md) before feature implementation.
