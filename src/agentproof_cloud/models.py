"""Small immutable data structures for scanner output."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    message: str
    path: str
    line: int
    evidence: str
    remediation: str
    category: str
    confidence: str = "high"

    def as_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ScanReport:
    scanned_files: tuple[str, ...]
    findings: tuple[Finding, ...]

    @property
    def error_count(self) -> int:
        return sum(item.rule_id == "APC000" for item in self.findings)

    def as_dict(self) -> dict[str, object]:
        return {
            "tool": "agentproof-cloud",
            "version": "0.1.0",
            "scanned_files": list(self.scanned_files),
            "summary": {
                "files_scanned": len(self.scanned_files),
                "findings": len(self.findings),
                "parse_errors": self.error_count,
            },
            "findings": [item.as_dict() for item in self.findings],
        }
