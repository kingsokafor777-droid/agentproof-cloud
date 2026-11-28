# Contributing

Thanks for helping improve AgentProof Cloud. The project is an early, intentionally narrow scanner; focused, well-evidenced changes are preferred over broad rule volume.

## Before opening a pull request

1. Open or link an issue for significant feature/rule changes.
2. Add a positive fixture and a safe near-neighbor fixture for every new security rule.
3. Explain the exact pattern detected, severity rationale, evidence shown to a developer, remediation, and known limitations.
4. Run `ruff check .`, `pytest`, and `python -m build` locally.
5. Keep scans deterministic and local. Do not add telemetry, network calls, cloud credential requirements, or automatic infrastructure changes without prior discussion and explicit design approval.

## Rule quality bar

Prefer explicit, statically provable risky configuration over speculative inference. If a value is dynamic or the effective policy depends on other files or cloud state, say so in the documentation rather than presenting the result as certain. Include a safe counterexample to prevent overbroad matching.

## Pull requests

Keep each pull request scoped and describe behavior, tests, compatibility, and any false-positive tradeoffs. Never include credentials, private customer configuration, or exploit payloads targeting real systems.
