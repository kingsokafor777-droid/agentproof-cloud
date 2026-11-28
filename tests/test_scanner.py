from __future__ import annotations

import json
import subprocess
from pathlib import Path

from agentproof_cloud.cli import main
from agentproof_cloud.sarif import to_sarif
from agentproof_cloud.scanner import changed_paths, scan_paths

ROOT = Path(__file__).parent
FIXTURES = ROOT / "fixtures"


def test_risky_terraform_fixture_triggers_expected_rules() -> None:
    report = scan_paths([FIXTURES / "terraform" / "risky.tf"])
    assert {finding.rule_id for finding in report.findings} == {
        "APC-TF-001",
        "APC-TF-002",
        "APC-TF-003",
        "APC-TF-004",
        "APC-TF-005",
    }
    assert all(finding.path.endswith("risky.tf") for finding in report.findings)
    assert all(finding.line > 0 for finding in report.findings)


def test_safe_terraform_fixture_has_no_findings() -> None:
    report = scan_paths([FIXTURES / "terraform" / "safe.tf"])
    assert report.findings == ()


def test_risky_kubernetes_fixture_triggers_expected_rules() -> None:
    report = scan_paths([FIXTURES / "kubernetes" / "risky.yaml"])
    assert {finding.rule_id for finding in report.findings} == {
        "APC-K8S-001",
        "APC-K8S-002",
        "APC-K8S-003",
        "APC-K8S-004",
        "APC-K8S-005",
        "APC-K8S-006",
    }
    assert all(finding.line > 0 for finding in report.findings)


def test_safe_kubernetes_fixture_has_no_findings() -> None:
    report = scan_paths([FIXTURES / "kubernetes" / "safe.yaml"])
    assert report.findings == ()


def test_scan_directory_skips_generated_directories(tmp_path: Path) -> None:
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "hidden.tf").write_text(
        'resource "aws_s3_bucket_acl" "bad" { acl = "public-read" }', encoding="utf-8"
    )
    (tmp_path / "safe.yaml").write_text("apiVersion: v1\nkind: ConfigMap\n", encoding="utf-8")
    report = scan_paths([tmp_path])
    assert len(report.scanned_files) == 1
    assert report.scanned_files[0].endswith("safe.yaml")
    assert report.findings == ()


def test_parse_errors_fail_closed(tmp_path: Path) -> None:
    malformed = tmp_path / "bad.yaml"
    malformed.write_text("kind: [unfinished", encoding="utf-8")
    report = scan_paths([malformed])
    assert report.error_count == 1
    assert report.findings[0].rule_id == "APC000"
    assert report.findings[0].severity == "HIGH"


def test_sarif_has_valid_rule_ids_and_regions() -> None:
    report = scan_paths([FIXTURES / "kubernetes" / "risky.yaml"])
    sarif = to_sarif(report)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert len(run["results"]) == 6
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] > 0
    assert {rule["id"] for rule in run["tool"]["driver"]["rules"]} >= {
        "APC-TF-001",
        "APC-K8S-006",
        "APC000",
    }


def test_cli_json_and_threshold_exit_codes(capsys) -> None:
    risky = FIXTURES / "terraform" / "risky.tf"
    assert main(["scan", str(risky), "--format", "json", "--fail-on", "HIGH"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["findings"] == 5
    assert main(["scan", str(risky), "--format", "json", "--fail-on", "none"]) == 0
    json.loads(capsys.readouterr().out)


def test_cli_sarif_output_file(tmp_path: Path, capsys) -> None:
    output = tmp_path / "reports" / "scan.sarif"
    result = main(
        [
            "scan",
            str(FIXTURES / "kubernetes" / "safe.yaml"),
            "--format",
            "sarif",
            "--output",
            str(output),
        ]
    )
    assert result == 0
    assert capsys.readouterr().out == ""
    assert json.loads(output.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_diff_mode_includes_worktree_modifications_and_new_iac(tmp_path: Path, monkeypatch) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "AgentProof Test"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "config", "user.email", "agentproof-test@example.invalid"],
        cwd=tmp_path,
        check=True,
    )
    tracked = tmp_path / "tracked.tf"
    tracked.write_text('resource "aws_s3_bucket_acl" "x" { acl = "private" }\n', encoding="utf-8")
    unchanged = tmp_path / "unchanged.yaml"
    unchanged.write_text("apiVersion: v1\nkind: ConfigMap\n", encoding="utf-8")
    subprocess.run(["git", "add", "tracked.tf", "unchanged.yaml"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "fixture base"], cwd=tmp_path, check=True)
    base = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, check=True, capture_output=True, text=True
    ).stdout.strip()
    tracked.write_text(
        'resource "aws_s3_bucket_acl" "x" { acl = "public-read" }\n', encoding="utf-8"
    )
    new_file = tmp_path / "new.tf.json"
    new_file.write_text(
        '{"resource":{"aws_s3_bucket_acl":{"new":{"acl":"public-read"}}}}',
        encoding="utf-8",
    )

    monkeypatch.chdir(tmp_path)
    changed = changed_paths(base)
    assert {path.name for path in changed} == {"tracked.tf", "new.tf.json"}
    report = scan_paths(changed)
    assert [finding.rule_id for finding in report.findings] == ["APC-TF-002", "APC-TF-002"]


def test_empty_diff_does_not_fall_back_to_full_repository_scan(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert scan_paths([]).scanned_files == ()
    assert main(["scan", "--diff-base", "HEAD"]) == 2
