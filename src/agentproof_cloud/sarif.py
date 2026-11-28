"""SARIF 2.1.0 serialization."""

from __future__ import annotations

from .models import ScanReport
from .rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def to_sarif(report: ScanReport) -> dict[str, object]:
    rule_entries = []
    for rule in sorted(RULES.values(), key=lambda item: item.rule_id):
        level = "error" if rule.severity in {"HIGH", "CRITICAL"} else "warning"
        rule_entries.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation, "markdown": rule.remediation},
                "defaultConfiguration": {"level": level},
                "properties": {"severity": rule.severity, "category": rule.category},
            }
        )

    results = []
    for finding in report.findings:
        markdown = (
            f"{finding.message}\n\n"
            f"**Evidence:** `{finding.evidence}`\n\n"
            f"**Remediation:** {finding.remediation}"
        )
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": "error" if finding.severity in {"HIGH", "CRITICAL"} else "warning",
                "message": {"text": finding.message, "markdown": markdown},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path, "uriBaseId": "%SRCROOT%"},
                            "region": {"startLine": max(finding.line, 1)},
                        }
                    }
                ],
                "properties": {
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "category": finding.category,
                    "evidence": finding.evidence,
                    "remediation": finding.remediation,
                },
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentProof Cloud",
                        "version": "0.1.0",
                        "rules": rule_entries,
                    }
                },
                "results": results,
                "columnKind": "utf16CodeUnits",
                "properties": {
                    "filesScanned": len(report.scanned_files),
                    "parseErrors": report.error_count,
                },
            }
        ],
    }
