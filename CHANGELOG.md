# Changelog

This changelog records repository milestones. There are no published software releases; the 49 feature modules remain proposed documentation.

## Unreleased

- Implement the foundational Rust SADA Core workspace, runnable binary, validated configuration, graceful shutdown, and safe HTTP API.
- Add tenant-scoped PostgreSQL migrations, repositories, atomic ingest commit, idempotency, audit chain, scoped bearer/HMAC authentication, detection, risk scoring, incidents, notifications, intelligence, and evidence metadata.
- Add real HTTP behavior tests and disposable PostgreSQL integration tests.
- Add CI workflows that build, lint, test, audit, and validate the Rust service while preserving repository documentation, workflow-security, secret-scan, and Scorecard checks.
- Add the module status registry and CI architecture, audit, testing, quality-gate, setup, and report documentation.
- Add repository contribution, governance, security reporting, support, and attribution guidance.
- Add documentation linting, module/link integrity validation, workflow security checks, secret scanning, Dependabot configuration, and OpenSSF Scorecard workflow.
- No deployment, live collection, Python Zyrix adapter, feature-module implementation, or publish step is introduced.

## Documentation baseline

- The repository contains architecture documentation for 49 proposed security feature modules.
- The Python Zyrix adapter and feature-specific detection algorithms are not implemented.
