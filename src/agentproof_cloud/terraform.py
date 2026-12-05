"""Terraform HCL/JSON checks. The scanner never evaluates expressions or contacts a cloud API."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import hcl2

from .models import Finding
from .rules import RULES

SENSITIVE_PORTS = {22, 23, 3306, 3389, 5432, 6379, 9200, 11211, 2375, 2376, 27017}
INTERNET_CIDRS = {"0.0.0.0/0", "::/0"}
PUBLIC_ACLS = {"public-read", "public-read-write"}


def _values(value: Any) -> Iterator[Any]:
    if isinstance(value, dict):
        for child in value.values():
            yield from _values(child)
    elif isinstance(value, list):
        for child in value:
            yield from _values(child)
    else:
        yield value


def _strings(value: Any) -> list[str]:
    return [item.strip() for item in _values(value) if isinstance(item, str)]


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _load_hcl(text: str) -> dict[str, Any]:
    """Load HCL with a stable unquoted representation across python-hcl2 versions."""
    options_type = getattr(getattr(hcl2, "utils", None), "SerializationOptions", None)
    if options_type is None:
        return hcl2.loads(text)
    return hcl2.loads(
        text,
        serialization_options=options_type(strip_string_quotes=True),
    )


def _resource_blocks(parsed: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    resources = parsed.get("resource", [])
    if isinstance(resources, dict):
        resources = [resources]
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        for resource_type, named in resource.items():
            if not isinstance(named, dict):
                continue
            for name, attributes in named.items():
                if isinstance(attributes, dict):
                    yield str(resource_type), str(name), attributes


def _resource_line(text: str, resource_type: str, name: str) -> int:
    pattern = re.compile(
        rf'^\s*resource\s+["\']{re.escape(resource_type)}["\']\s+'
        rf'["\']{re.escape(name)}["\']\s*\{{',
        re.MULTILINE,
    )
    match = pattern.search(text)
    return text.count("\n", 0, match.start()) + 1 if match else 1


def _all_strings_in_key(attributes: dict[str, Any], key: str) -> list[str]:
    return _strings(attributes.get(key, []))


def _is_internet_exposed(attrs: dict[str, Any]) -> bool:
    cidrs: list[str] = []
    for key in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
        cidrs.extend(_all_strings_in_key(attrs, key))
    return any(item in INTERNET_CIDRS for item in cidrs)


def _sensitive_port(attrs: dict[str, Any]) -> int | None:
    low = _int(attrs.get("from_port", attrs.get("fromPort")))
    high = _int(attrs.get("to_port", attrs.get("toPort")))
    protocol = str(attrs.get("protocol", "")).lower()
    if protocol in {"-1", "all"}:
        return min(SENSITIVE_PORTS)
    if low is None or high is None:
        return None
    return next((port for port in sorted(SENSITIVE_PORTS) if low <= port <= high), None)


def _finding(rule_id: str, message: str, path: str, line: int, evidence: str) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        message=message,
        path=path,
        line=max(line, 1),
        evidence=evidence,
        remediation=rule.remediation,
        category=rule.category,
    )


def _jsonencode_object(value: str) -> Any | None:
    expression = value.strip()
    if expression.startswith("${") and expression.endswith("}"):
        expression = expression[2:-1].strip()
    prefix = "jsonencode("
    if not expression.startswith(prefix) or not expression.endswith(")"):
        return None
    body = expression[len(prefix) : -1]
    try:
        parsed = _load_hcl(f"__agentproof_policy = {body}")
    except Exception:
        return None
    return parsed.get("__agentproof_policy")


def _statement_dicts(value: Any) -> Iterator[dict[str, Any]]:
    """Extract statically visible IAM Statement objects from parsed policy values."""
    if isinstance(value, dict):
        for key, child in value.items():
            if str(key).lower() == "statement":
                statements = child if isinstance(child, list) else [child]
                for statement in statements:
                    if isinstance(statement, dict):
                        yield statement
            else:
                yield from _statement_dicts(child)
    elif isinstance(value, list):
        for child in value:
            yield from _statement_dicts(child)
    elif isinstance(value, str):
        candidates: list[Any] = []
        encoded_object = _jsonencode_object(value)
        if encoded_object is not None:
            candidates.append(encoded_object)
        stripped = value.strip()
        if stripped.startswith("{"):
            try:
                candidates.append(json.loads(stripped))
            except json.JSONDecodeError:
                pass
        for candidate in candidates:
            yield from _statement_dicts(candidate)


def _matches(value: Any, target: str) -> bool:
    return any(item.strip() == target for item in _strings(value))


def _policy_has_broad_allow(attributes: dict[str, Any]) -> bool:
    for statement in _statement_dicts(attributes):
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        if _matches(statement.get("Action", []), "*") and _matches(
            statement.get("Resource", []), "*"
        ):
            return True
    return False


def _policy_has_public_allow(attributes: dict[str, Any]) -> bool:
    for statement in _statement_dicts(attributes):
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        principal = statement.get("Principal", {})
        if _matches(principal, "*"):
            return True
    return False


def scan_terraform(path: Path, display_path: str, text: str) -> list[Finding]:
    """Parse one Terraform file and return high-confidence findings."""
    if path.name.endswith(".tf.json"):
        parsed = json.loads(text)
    else:
        parsed = _load_hcl(text)
    findings: list[Finding] = []

    for resource_type, name, attrs in _resource_blocks(parsed):
        line = _resource_line(text, resource_type, name)
        if resource_type in {"aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}:
            is_ingress = (
                resource_type == "aws_vpc_security_group_ingress_rule"
                or str(attrs.get("type", "")).lower() == "ingress"
            )
            if is_ingress and _is_internet_exposed(attrs):
                port = _sensitive_port(attrs)
                if port is not None:
                    findings.append(
                        _finding(
                            "APC-TF-001",
                            f"Internet-wide ingress reaches sensitive port {port}.",
                            display_path,
                            line,
                            f"resource {resource_type}.{name}: public CIDR with port {port}",
                        )
                    )
        elif resource_type == "aws_security_group":
            ingress_blocks = attrs.get("ingress", [])
            if not isinstance(ingress_blocks, list):
                ingress_blocks = [ingress_blocks]
            for ingress in ingress_blocks:
                if not isinstance(ingress, dict) or not _is_internet_exposed(ingress):
                    continue
                port = _sensitive_port(ingress)
                if port is not None:
                    findings.append(
                        _finding(
                            "APC-TF-001",
                            f"Internet-wide security-group ingress reaches sensitive port {port}.",
                            display_path,
                            line,
                            f"resource aws_security_group.{name}: public CIDR with port {port}",
                        )
                    )
                    break

        if resource_type in {"aws_s3_bucket", "aws_s3_bucket_acl"}:
            acl_values = {value.lower() for value in _all_strings_in_key(attrs, "acl")}
            public_grant = any(
                "acs.amazonaws.com/groups/global/allusers" in value.lower()
                for value in _strings(attrs)
            )
            if acl_values & PUBLIC_ACLS or public_grant:
                evidence = sorted(acl_values & PUBLIC_ACLS)
                if public_grant:
                    evidence.append("AllUsers group grant")
                findings.append(
                    _finding(
                        "APC-TF-002",
                        f"S3 resource {name} grants public ACL access.",
                        display_path,
                        line,
                        ", ".join(evidence),
                    )
                )

        if resource_type == "aws_s3_bucket_public_access_block":
            disabled = [
                key
                for key in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                )
                if attrs.get(key) is False or str(attrs.get(key, "")).strip().lower() == "false"
            ]
            if disabled:
                findings.append(
                    _finding(
                        "APC-TF-004",
                        f"S3 public-access guardrail setting(s) disabled: {', '.join(disabled)}.",
                        display_path,
                        line,
                        ", ".join(disabled),
                    )
                )

        if resource_type == "aws_s3_bucket_policy" and _policy_has_public_allow(attrs):
            findings.append(
                _finding(
                    "APC-TF-005",
                    f"S3 bucket policy {name} appears to allow a wildcard principal.",
                    display_path,
                    line,
                    "policy contains an Allow statement and a wildcard Principal",
                )
            )

        iam_policy_types = {
            "aws_iam_policy",
            "aws_iam_role_policy",
            "aws_iam_user_policy",
            "aws_iam_group_policy",
        }
        if resource_type in iam_policy_types and _policy_has_broad_allow(attrs):
            findings.append(
                _finding(
                    "APC-TF-003",
                    f"IAM policy {name} appears to allow every action on every resource.",
                    display_path,
                    line,
                    "policy statement contains Effect=Allow, Action=*, and Resource=*",
                )
            )

    return findings
