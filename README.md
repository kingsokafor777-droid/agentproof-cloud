# AgentProof Cloud

**A local-first security gate for cloud changes made by AI coding agents.** Catch risky Terraform and Kubernetes configuration before it is merged or applied—without cloud credentials, an LLM API key, or a hosted service.

> **Alpha / early access.** This is a small, deterministic first release—not a complete cloud-security scanner. Read the [scope and rule catalog](docs/rules.md), review findings before acting, and do not use it as the only security control.

[![CI](https://github.com/kingsokafor777-droid/agentproof-cloud/actions/workflows/ci.yml/badge.svg)](https://github.com/kingsokafor777-droid/agentproof-cloud/actions/workflows/ci.yml)
[![GitHub stars](https://img.shields.io/github/stars/kingsokafor777-droid/agentproof-cloud?style=social)](https://github.com/kingsokafor777-droid/agentproof-cloud/stargazers)
[![Latest release](https://img.shields.io/github/v/release/kingsokafor777-droid/agentproof-cloud?include_prereleases)](https://github.com/kingsokafor777-droid/agentproof-cloud/releases/latest)

## Why this exists

AI coding agents can produce infrastructure diffs quickly, but a fast review still needs concrete evidence. AgentProof Cloud focuses on a narrow, useful workflow: scan the changed infrastructure locally, show the exact risky construct and a suggested fix, and return a failing status when a high-severity issue is present. It does not execute Terraform, contact cloud APIs, or send your source code anywhere.

## Quick start

Requires Python 3.10 or newer. Install directly from GitHub:

```bash
python -m pip install 'git+https://github.com/kingsokafor777-droid/agentproof-cloud.git'
agentproof-cloud scan ./infra
```

To run the included demo, clone the repository so the sample file is available:

```bash
git clone https://github.com/kingsokafor777-droid/agentproof-cloud.git
cd agentproof-cloud
python -m pip install .
agentproof-cloud scan examples/demo
```

The demo is intentionally unsafe and exits with status `1` because the default threshold is `HIGH`:

```text
AgentProof Cloud scan
Files scanned: 1
Findings: 1

[HIGH] APC-TF-001 Internet-exposed sensitive ingress
  examples/demo/terraform.tf:2 — Internet-wide ingress reaches sensitive port 22.
  Evidence: resource aws_security_group_rule.demo_ssh: public CIDR with port 22
  Fix: Restrict the source CIDR to approved networks or remove the ingress rule. Prefer private connectivity and a managed access path.
```

For a clean exit while exploring, add `--fail-on none`:

```bash
agentproof-cloud scan examples/demo --fail-on none
```

To develop from a local checkout:

```bash
git clone https://github.com/kingsokafor777-droid/agentproof-cloud.git
cd agentproof-cloud
python -m pip install -e '.[dev]'
agentproof-cloud scan ./tests/fixtures
```

The first alpha recognizes Terraform `.tf` / `.tf.json` and Kubernetes YAML `.yaml` / `.yml`. Directories are scanned recursively; common generated/vendor directories such as `.git`, `.terraform`, `node_modules`, and virtual environments are skipped.

## Scan only an agent's changes

For a focused local review against a base ref, AgentProof Cloud scans modified/staged files plus new, non-ignored IaC files:

```bash
agentproof-cloud scan --diff-base origin/main
```

The base commit must be available locally. This mode reads Git metadata and files only; it does not execute Terraform or contact the network. Explicit paths and `--diff-base` cannot be combined. If there are no changed supported files, the scan reports zero files rather than silently scanning the whole repository.

## Output and CI

```bash
# Stable JSON for scripts
agentproof-cloud scan ./infra --format json --output findings.json

# SARIF 2.1.0 for code-scanning ingestion
agentproof-cloud scan ./infra --format sarif --output findings.sarif

# Change the exit threshold (default: HIGH); threshold names are case-insensitive
agentproof-cloud scan ./infra --fail-on MEDIUM
```

The command exits non-zero when any finding reaches the selected threshold. Parse errors always produce an `APC000` finding, because an unparsed file must not be reported as clean. The included [composite GitHub Action](.github/actions/scan/action.yml) runs the same local scanner and needs only repository read access. For PR changed-only mode, fetch the base commit and pass its SHA:

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: actions/setup-python@v5
    with:
      python-version: "3.12"
  - uses: kingsokafor777-droid/agentproof-cloud/.github/actions/scan@main
    with:
      base-ref: ${{ github.event.pull_request.base.sha }}
      fail-on: HIGH
```

Pin third-party actions to a reviewed full commit SHA in production. The action does not request cloud credentials or write permissions. To ingest SARIF into GitHub Code Scanning, call the CLI with `--format sarif --output findings.sarif` and upload that file in a separate workflow step; grant only the `security-events: write` permission needed for that upload.

## What the first release checks

The built-in checks focus on high-confidence patterns: internet-wide ingress to sensitive ports, public S3 ACLs and bucket policies, broad IAM wildcard allows, weakened S3 public-access guardrails, privileged Kubernetes containers, hostPath and host-namespace use, hostPort bindings, SYS_ADMIN capability, and wildcard RBAC. The complete catalog, severities, known limitations, and examples are in [docs/rules.md](docs/rules.md).

## Trust and limitations

- **Local-only:** no telemetry, cloud API calls, agent execution, or source upload.
- **Deterministic:** findings come from parsed configuration and fixed rules; there is no LLM judgment in the scan.
- **Not exhaustive:** dynamic HCL expressions, generated policies, custom YAML schemas, cross-file Terraform module evaluation, cloud state, and provider-specific defaults are not fully resolved.
- **Review required:** findings can require context; an empty result is not proof that an environment is secure.
- **No apply step:** the tool only reads files and reports findings; it never runs `terraform plan/apply` or `kubectl`.

Report false positives, missed cases, or security issues through the [issue tracker](https://github.com/kingsokafor777-droid/agentproof-cloud/issues) and see [CONTRIBUTING.md](CONTRIBUTING.md).

## Development

```bash
python -m pip install -e '.[dev]'
ruff check .
pytest
python -m build
```

## License

MIT; see [LICENSE](LICENSE).
