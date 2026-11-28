"""File discovery and orchestration for the local scanner."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import yaml

from .kubernetes import scan_kubernetes
from .models import Finding, ScanReport
from .rules import RULES
from .terraform import scan_terraform

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".terraform",
    ".venv",
    "venv",
    "node_modules",
    "vendor",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
}


class DiffError(RuntimeError):
    """Raised when git cannot resolve the requested change base."""


def _supported(path: Path) -> bool:
    return path.name.endswith(".tf.json") or path.suffix.lower() in {".tf", ".yaml", ".yml"}


def changed_paths(base_ref: str) -> list[Path]:
    """Return supported changed files vs a commit, including non-ignored untracked files."""
    try:
        root_result = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            check=True,
            capture_output=True,
            text=True,
        )
        root = Path(root_result.stdout.strip()).resolve()
        commit_result = subprocess.run(
            [
                "git",
                "rev-parse",
                "--verify",
                "--end-of-options",
                f"{base_ref}^{{commit}}",
            ],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        )
        base_commit = commit_result.stdout.strip()
        diff_result = subprocess.run(
            [
                "git",
                "diff",
                "--name-only",
                "--diff-filter=ACMR",
                "-z",
                base_commit,
                "--",
            ],
            cwd=root,
            check=True,
            capture_output=True,
        )
        untracked_result = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard", "-z"],
            cwd=root,
            check=True,
            capture_output=True,
        )
    except FileNotFoundError as exc:
        raise DiffError("Git is required for --diff-base but was not found.") from exc
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr or ""
        detail = (
            stderr.decode("utf-8", errors="replace") if isinstance(stderr, bytes) else str(stderr)
        ).strip()
        if not detail and isinstance(exc.stdout, str):
            detail = exc.stdout.strip()
        raise DiffError(detail or "Could not resolve the Git repository or base commit.") from exc

    names = set(diff_result.stdout.decode("utf-8", errors="surrogateescape").split("\0"))
    names.update(untracked_result.stdout.decode("utf-8", errors="surrogateescape").split("\0"))
    paths = []
    for name in sorted(filter(None, names)):
        candidate = root / name
        if candidate.is_file() and not candidate.is_symlink() and _supported(candidate):
            paths.append(candidate.resolve())
    return paths


def _discover(inputs: list[str | Path]) -> tuple[list[Path], list[Finding]]:
    files: set[Path] = set()
    errors: list[Finding] = []
    for item in inputs:
        requested = Path(item).expanduser()
        if not requested.exists():
            rule = RULES["APC000"]
            errors.append(
                Finding(
                    rule_id="APC000",
                    title=rule.title,
                    severity=rule.severity,
                    message=f"Input path does not exist: {item}",
                    path=str(item),
                    line=1,
                    evidence="path not found",
                    remediation="Check the path and rerun the scan.",
                    category=rule.category,
                )
            )
            continue
        if requested.is_symlink():
            continue
        if requested.is_file():
            if _supported(requested):
                files.add(requested.resolve())
            continue
        if requested.is_dir():
            for current, dirs, names in os.walk(requested, followlinks=False):
                current_path = Path(current)
                dirs[:] = sorted(
                    directory
                    for directory in dirs
                    if directory not in SKIP_DIRS and not (current_path / directory).is_symlink()
                )
                for name in names:
                    candidate = current_path / name
                    if candidate.is_symlink() or not _supported(candidate):
                        continue
                    files.add(candidate.resolve())
    return sorted(files, key=lambda path: path.as_posix()), errors


def _display_path(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return os.path.relpath(path, Path.cwd()).replace(os.sep, "/")


def _parse_error(path: Path, display_path: str, exc: Exception) -> Finding:
    rule = RULES["APC000"]
    detail = str(exc).strip().splitlines()[0] if str(exc).strip() else exc.__class__.__name__
    return Finding(
        rule_id="APC000",
        title=rule.title,
        severity=rule.severity,
        message=f"Could not analyze {display_path}: {detail}",
        path=display_path,
        line=1,
        evidence=f"{path.name}: {exc.__class__.__name__}",
        remediation=rule.remediation,
        category=rule.category,
    )


def scan_paths(inputs: list[str | Path]) -> ScanReport:
    """Scan supported files under the supplied paths without executing them."""
    paths, findings = _discover(inputs)
    scanned: list[str] = []
    for path in paths:
        display_path = _display_path(path)
        scanned.append(display_path)
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            findings.append(_parse_error(path, display_path, exc))
            continue
        try:
            if path.name.endswith(".tf.json") or path.suffix.lower() == ".tf":
                findings.extend(scan_terraform(path, display_path, text))
            elif path.suffix.lower() in {".yaml", ".yml"}:
                findings.extend(scan_kubernetes(path, display_path, text))
        except (json.JSONDecodeError, yaml.YAMLError, ValueError) as exc:
            findings.append(_parse_error(path, display_path, exc))
        except Exception as exc:
            # Fail closed if a parser dependency changes its exception type.
            findings.append(_parse_error(path, display_path, exc))
    findings.sort(key=lambda item: (item.path, item.line, item.rule_id, item.message))
    return ScanReport(tuple(scanned), tuple(findings))
