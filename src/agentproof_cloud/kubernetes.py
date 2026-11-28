"""Kubernetes manifest checks using safe YAML parsing."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import yaml

from .models import Finding
from .rules import RULES

WORKLOAD_KINDS = {
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "ReplicaSet",
    "ReplicationController",
}


def _key_line(text: str, key: str, start: int, end: int) -> int:
    lines = text.splitlines()
    key_pattern = re.compile(rf"^\s*{re.escape(key)}\s*:")
    token_pattern = re.compile(rf"\b{re.escape(key)}\b")
    for index in range(max(start - 1, 0), min(end, len(lines))):
        if key_pattern.search(lines[index]):
            return index + 1
    for index in range(max(start - 1, 0), min(end, len(lines))):
        if token_pattern.search(lines[index]):
            return index + 1
    return max(start, 1)


def _document_ranges(text: str) -> list[tuple[int, int]]:
    nodes = list(yaml.compose_all(text))
    ranges: list[tuple[int, int]] = []
    for node in nodes:
        if node is None:
            ranges.append((1, 1))
            continue
        start = node.start_mark.line + 1
        end = node.end_mark.line + 1
        ranges.append((start, max(end, start)))
    return ranges


def _pod_spec(document: dict[str, Any]) -> dict[str, Any] | None:
    kind = document.get("kind")
    spec = document.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind in WORKLOAD_KINDS:
        template = spec.get("template", {})
        return (
            template.get("spec")
            if isinstance(template, dict) and isinstance(template.get("spec"), dict)
            else None
        )
    if kind == "CronJob":
        job_template = spec.get("jobTemplate", {})
        job_spec = job_template.get("spec", {}) if isinstance(job_template, dict) else {}
        template = job_spec.get("template", {}) if isinstance(job_spec, dict) else {}
        pod_spec = template.get("spec") if isinstance(template, dict) else None
        return pod_spec if isinstance(pod_spec, dict) else None
    return None


def _containers(pod_spec: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    for field in ("containers", "initContainers", "ephemeralContainers"):
        items = pod_spec.get(field, [])
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    yield field, item


def _strings(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [item for child in value.values() for item in _strings(child)]
    if isinstance(value, list):
        return [item for child in value for item in _strings(child)]
    return [value] if isinstance(value, str) else []


def _finding(rule_id: str, message: str, path: str, line: int, evidence: str) -> Finding:
    rule = RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        title=rule.title,
        severity=rule.severity,
        message=message,
        path=path,
        line=max(line, 1),
        evidence=evidence,
        remediation=rule.remediation,
        category=rule.category,
    )


def scan_kubernetes(path: Path, display_path: str, text: str) -> list[Finding]:
    """Scan Kubernetes YAML documents without loading custom Python objects."""
    docs = list(yaml.safe_load_all(text))
    ranges = _document_ranges(text)
    findings: list[Finding] = []

    for doc_index, doc in enumerate(docs):
        if doc is None or not isinstance(doc, dict):
            continue
        start, end = (
            ranges[doc_index] if doc_index < len(ranges) else (1, max(len(text.splitlines()), 1))
        )
        kind = str(doc.get("kind", "Unknown"))
        metadata = doc.get("metadata")
        name = str(metadata.get("name", "<unnamed>")) if isinstance(metadata, dict) else "<unnamed>"
        pod_spec = _pod_spec(doc)
        if pod_spec is not None:
            for key in ("hostNetwork", "hostPID", "hostIPC"):
                if pod_spec.get(key) is True:
                    findings.append(
                        _finding(
                            "APC-K8S-003",
                            f"{kind}/{name} enables {key}.",
                            display_path,
                            _key_line(text, key, start, end),
                            f"spec.{key}: true",
                        )
                    )
            volumes = pod_spec.get("volumes", [])
            if isinstance(volumes, list):
                for volume in volumes:
                    if isinstance(volume, dict) and isinstance(volume.get("hostPath"), dict):
                        findings.append(
                            _finding(
                                "APC-K8S-002",
                                f"{kind}/{name} mounts hostPath volume "
                                f"{volume.get('name', '<unnamed>')}.",
                                display_path,
                                _key_line(text, "hostPath", start, end),
                                f"hostPath.path: {volume['hostPath'].get('path', '<unspecified')}",
                            )
                        )
            for section, container in _containers(pod_spec):
                container_name = str(container.get("name", "<unnamed>"))
                security = container.get("securityContext", {})
                if isinstance(security, dict) and security.get("privileged") is True:
                    findings.append(
                        _finding(
                            "APC-K8S-001",
                            f"Container {container_name} in {kind}/{name} runs privileged.",
                            display_path,
                            _key_line(text, "privileged", start, end),
                            f"{section}[{container_name}].securityContext.privileged: true",
                        )
                    )
                if isinstance(security, dict):
                    capabilities = security.get("capabilities", {})
                    added = (
                        _strings(capabilities.get("add", []))
                        if isinstance(capabilities, dict)
                        else []
                    )
                    if any(value.upper() == "SYS_ADMIN" for value in added):
                        findings.append(
                            _finding(
                                "APC-K8S-005",
                                f"Container {container_name} in {kind}/{name} adds SYS_ADMIN.",
                                display_path,
                                _key_line(text, "SYS_ADMIN", start, end),
                                f"{section}[{container_name}].securityContext.capabilities.add "
                                "includes SYS_ADMIN",
                            )
                        )
                ports = container.get("ports", [])
                if isinstance(ports, list) and any(
                    isinstance(item, dict)
                    and isinstance(item.get("hostPort"), int)
                    and item["hostPort"] > 0
                    for item in ports
                ):
                    findings.append(
                        _finding(
                            "APC-K8S-004",
                            f"Container {container_name} in {kind}/{name} binds a hostPort.",
                            display_path,
                            _key_line(text, "hostPort", start, end),
                            f"{section}[{container_name}] sets hostPort",
                        )
                    )

        if kind in {"Role", "ClusterRole"}:
            rules = doc.get("rules", [])
            if isinstance(rules, list):
                for rule in rules:
                    if not isinstance(rule, dict):
                        continue
                    verbs = [item.lower() for item in _strings(rule.get("verbs", []))]
                    resources = [item.lower() for item in _strings(rule.get("resources", []))]
                    if "*" in verbs and "*" in resources:
                        findings.append(
                            _finding(
                                "APC-K8S-006",
                                f"{kind}/{name} grants wildcard verbs on wildcard resources.",
                                display_path,
                                _key_line(text, "verbs", start, end),
                                "RBAC rule contains verbs: ['*'] and resources: ['*']",
                            )
                        )
                        break
    return findings
