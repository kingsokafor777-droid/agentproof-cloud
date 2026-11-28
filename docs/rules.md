# Built-in rules (alpha)

AgentProof Cloud uses a deliberately small, deterministic rule set. Findings are evidence-based indicators, not a complete assessment of the target cloud environment. Terraform expressions are parsed but not evaluated; the scanner does not resolve modules, variables, data sources, provider defaults, or live cloud state.

| ID | Severity | Detects | Important limitation |
|---|---|---|---|
| `APC-TF-001` | High | Internet-wide (`0.0.0.0/0` or `::/0`) Terraform security-group ingress that includes a sensitive port such as SSH, RDP, common databases, Redis, or Docker API. | Dynamic port/CIDR expressions are not evaluated; only explicit ports/CIDRs are matched. |
| `APC-TF-002` | High | Explicit `public-read` / `public-read-write` S3 ACLs or a public AllUsers grant. | Does not infer effective access from bucket policies, access points, organization policy, or account settings. |
| `APC-TF-003` | High | Explicit IAM Allow statement with `Action: "*"` and `Resource: "*"` in supported inline/resource policy forms. | Does not resolve policy variables, modules, conditions, permissions boundaries, SCPs, or trust relationships; check the exact policy semantics. |
| `APC-TF-004` | Medium | An explicit `false` in an S3 public-access-block setting. | A disabled setting alone does not make a bucket public; this is a guardrail warning. |
| `APC-TF-005` | High | An S3 bucket-policy representation containing an Allow effect and wildcard principal. | Complex HCL expressions and equivalent encodings may not be recognized; conditions may materially restrict access. |
| `APC-K8S-001` | High | `securityContext.privileged: true` on regular, init, or ephemeral containers in common pod workload kinds. | Custom resources and nonstandard pod templates are not traversed. |
| `APC-K8S-002` | High | Any `hostPath` volume in a common pod workload kind. | Does not inspect admission policies or prove whether the path is sensitive. |
| `APC-K8S-003` | High | `hostNetwork`, `hostPID`, or `hostIPC` explicitly enabled in a common pod workload kind. | Custom resources are not traversed. |
| `APC-K8S-004` | Medium | A positive integer `hostPort` on a container. | Does not inspect node firewall rules or determine reachability. |
| `APC-K8S-005` | High | `SYS_ADMIN` added to a container's Linux capabilities. | Capability normalization is case-insensitive; other dangerous capabilities are not yet covered. |
| `APC-K8S-006` | High | A Role/ClusterRole rule with wildcard verbs and wildcard resources. | A separate review is still required for aggregation, bindings, API groups, and effective permissions. |
| `APC000` | High | A file could not be parsed, so it was not analyzed. | Fix the syntax issue and rerun; parse errors are intentionally fail-closed by default. |

## Severity and exit behavior

The default CLI exit threshold is `HIGH`: a High or Critical finding, including `APC000`, exits non-zero. `--fail-on MEDIUM` also fails for Medium findings; `--fail-on LOW` fails for all currently defined severities; `--fail-on none` disables finding-based failure. The scanner does not currently emit Low or Critical rules.

## Test fixtures

Positive and negative fixtures live under `tests/fixtures/`. Every rule change should include a test for the unsafe pattern and a nearby safe case to limit false positives.
