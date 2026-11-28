"""Built-in rule catalog for the first alpha release."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    description: str
    remediation: str
    category: str


RULES: dict[str, Rule] = {
    "APC-TF-001": Rule(
        "APC-TF-001",
        "Internet-exposed sensitive ingress",
        "HIGH",
        (
            "A security-group ingress rule exposes an administrative or data-service port "
            "to the entire internet."
        ),
        (
            "Restrict the source CIDR to approved networks or remove the ingress rule. "
            "Prefer private connectivity and a managed access path."
        ),
        "network",
    ),
    "APC-TF-002": Rule(
        "APC-TF-002",
        "Public S3 ACL or grant",
        "HIGH",
        "An S3 bucket ACL grants read or write access to the public AllUsers group.",
        (
            "Remove the public ACL/grant. Use a narrowly scoped bucket policy and keep S3 "
            "Block Public Access enabled unless a reviewed exception requires otherwise."
        ),
        "storage",
    ),
    "APC-TF-003": Rule(
        "APC-TF-003",
        "Broad IAM allow policy",
        "HIGH",
        "An IAM policy statement appears to allow wildcard actions on wildcard resources.",
        (
            "Replace wildcard actions and resources with the smallest action/resource set "
            "required. Review conditions and trust policies separately."
        ),
        "identity",
    ),
    "APC-TF-004": Rule(
        "APC-TF-004",
        "S3 public-access guardrail weakened",
        "MEDIUM",
        (
            "An S3 public-access-block setting is explicitly disabled. This weakens a "
            "preventive control but does not alone prove the bucket is public."
        ),
        (
            "Keep all four S3 Block Public Access settings enabled unless a documented, "
            "reviewed exception requires a specific setting to be disabled."
        ),
        "storage",
    ),
    "APC-TF-005": Rule(
        "APC-TF-005",
        "Public S3 bucket policy",
        "HIGH",
        "An S3 bucket policy appears to allow a wildcard principal.",
        (
            "Remove the wildcard principal or tightly constrain access with explicit "
            "principals, actions, resources, and conditions."
        ),
        "storage",
    ),
    "APC-K8S-001": Rule(
        "APC-K8S-001",
        "Privileged container",
        "HIGH",
        "A Kubernetes container is configured to run in privileged mode.",
        (
            "Remove privileged mode. Grant only the specific Linux capability or device "
            "access required, and isolate workloads with an appropriate runtime class "
            "when needed."
        ),
        "workload",
    ),
    "APC-K8S-002": Rule(
        "APC-K8S-002",
        "Host filesystem mount",
        "HIGH",
        "A pod mounts a hostPath volume from the node filesystem.",
        (
            "Use a persistent volume or another managed storage interface. If hostPath is "
            "unavoidable, constrain the path and mount read-only with admission controls."
        ),
        "workload",
    ),
    "APC-K8S-003": Rule(
        "APC-K8S-003",
        "Host namespace sharing",
        "HIGH",
        "A pod shares the host network, process, or IPC namespace.",
        (
            "Disable host namespace sharing unless it is essential for a reviewed node-level "
            "workload; isolate and tightly constrain any exception."
        ),
        "workload",
    ),
    "APC-K8S-004": Rule(
        "APC-K8S-004",
        "Host port binding",
        "MEDIUM",
        "A container binds a port directly on the Kubernetes node.",
        (
            "Prefer a Service or Ingress. If hostPort is necessary, restrict exposure at "
            "the network boundary and document the node-level exception."
        ),
        "network",
    ),
    "APC-K8S-005": Rule(
        "APC-K8S-005",
        "Dangerous SYS_ADMIN capability",
        "HIGH",
        "A container adds the broad SYS_ADMIN Linux capability.",
        (
            "Remove SYS_ADMIN and grant a narrower capability only if required. Review the "
            "workload's seccomp and AppArmor/SELinux profile."
        ),
        "workload",
    ),
    "APC-K8S-006": Rule(
        "APC-K8S-006",
        "Wildcard RBAC permissions",
        "HIGH",
        "A Kubernetes Role or ClusterRole grants wildcard verbs and wildcard resources.",
        (
            "Replace wildcards with the minimum verbs, API groups, and resources required; "
            "prefer a namespaced Role over a ClusterRole where possible."
        ),
        "identity",
    ),
    "APC000": Rule(
        "APC000",
        "Input could not be analyzed",
        "HIGH",
        (
            "The scanner could not parse an input file, so security checks were not "
            "performed on that file."
        ),
        "Fix the syntax error and rerun the scan. Do not treat an unparsed file as clean.",
        "scanner",
    ),
}

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def meets_threshold(severity: str, threshold: str) -> bool:
    """Return whether a finding is at or above the chosen fail threshold."""
    if threshold.lower() == "none":
        return False
    return SEVERITY_ORDER.get(severity.upper(), 0) >= SEVERITY_ORDER.get(threshold.upper(), 99)
