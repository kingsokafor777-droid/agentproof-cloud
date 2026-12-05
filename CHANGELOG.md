# Changelog

Notable changes are recorded here. AgentProof Cloud is in alpha; rule coverage and output formats may evolve.

## 0.1.0 — 2026-12-05

First public alpha release.

- Scan Terraform HCL/JSON and common Kubernetes YAML locally, without cloud credentials or source uploads.
- Report deterministic findings for risky network ingress, public S3 access, broad IAM permissions, and Kubernetes workload/RBAC risks.
- Emit text, JSON, or SARIF output, with configurable severity-based exit thresholds.
- Scan changed infrastructure files in Git worktrees and CI through the included composite GitHub Action.
- Fail closed on parse errors rather than silently treating unparsed files as clean.
- Support python-hcl2 7.x and 8.x with stable Terraform resource detection.

See [README.md](README.md) for installation and the included quick demo, and [docs/rules.md](docs/rules.md) for coverage and limitations.
