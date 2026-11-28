"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .rules import RULES, meets_threshold
from .sarif import to_sarif
from .scanner import DiffError, changed_paths, scan_paths


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentproof-cloud",
        description="Local-first static security checks for Terraform and Kubernetes manifests.",
    )
    parser.add_argument("--version", action="version", version=f"agentproof-cloud {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan", help="Scan files or directories without executing infrastructure"
    )
    scan.add_argument("paths", nargs="*", help="Paths to scan (default: current directory)")
    scan.add_argument(
        "--diff-base",
        help="Scan only changed IaC files vs this Git commit/ref (includes untracked files)",
    )
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--output", help="Write output to a file instead of stdout")
    scan.add_argument(
        "--fail-on",
        type=str.lower,
        choices=("none", "low", "medium", "high", "critical"),
        default="high",
        help="Exit non-zero when a finding meets this severity (default: high)",
    )
    commands.add_parser("list-rules", help="List built-in rule IDs and severities")
    return parser


def _text_output(report) -> str:
    lines = ["AgentProof Cloud scan", f"Files scanned: {len(report.scanned_files)}"]
    if not report.findings:
        lines.extend(["Findings: 0", "No findings from the built-in rules."])
        return "\n".join(lines) + "\n"
    lines.append(f"Findings: {len(report.findings)}")
    for finding in report.findings:
        lines.append(
            f"\n[{finding.severity}] {finding.rule_id} {finding.title}"
            f"\n  {finding.path}:{finding.line} — {finding.message}"
            f"\n  Evidence: {finding.evidence}"
            f"\n  Fix: {finding.remediation}"
        )
    return "\n".join(lines) + "\n"


def _format_output(report, output_format: str) -> str:
    if output_format == "json":
        return json.dumps(report.as_dict(), indent=2, sort_keys=True) + "\n"
    if output_format == "sarif":
        return json.dumps(to_sarif(report), indent=2, sort_keys=True) + "\n"
    return _text_output(report)


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "list-rules":
        for rule in sorted(RULES.values(), key=lambda item: item.rule_id):
            print(f"{rule.rule_id}\t{rule.severity}\t{rule.title}")
        return 0

    if args.diff_base:
        if args.paths:
            parser.error("--diff-base cannot be combined with explicit paths")
        try:
            scan_inputs = changed_paths(args.diff_base)
        except DiffError as exc:
            print(f"agentproof-cloud: {exc}", file=sys.stderr)
            return 2
    else:
        scan_inputs = args.paths or ["."]

    report = scan_paths(scan_inputs)
    rendered = _format_output(report, args.format)
    if args.output:
        destination = Path(args.output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(rendered, encoding="utf-8")
        if args.format == "text":
            print(f"Wrote scan report to {destination}")
    else:
        sys.stdout.write(rendered)

    return int(any(meets_threshold(item.severity, args.fail_on) for item in report.findings))


if __name__ == "__main__":
    raise SystemExit(main())
