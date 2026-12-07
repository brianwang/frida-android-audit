from __future__ import annotations

import json
from pathlib import Path

import pytest
from fandraudit.cli import main

from .axml_fixture import sample_manifest


def test_self_test(capsys):
    assert main(["--self-test"]) == 0
    output = capsys.readouterr().out
    assert "PASS" in output
    assert "FAIL" not in output


def test_static_audit_writes_reports(manifest_apk, tmp_path, capsys):
    report_dir = tmp_path / "out"
    assert main(["--apk", str(manifest_apk), "--report", str(report_dir)]) == 0

    out = capsys.readouterr().out
    assert "4/4 protections found" in out
    assert (report_dir / "report.md").is_file()
    assert (report_dir / "report.json").is_file()

    markdown = (report_dir / "report.md").read_text(encoding="utf-8")
    assert "**Verdict: found**" in markdown
    payload = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
    assert payload["target"]["package"] == "com.example.auditfixture"
    assert payload["mode"] == "static"
    assert payload["summary"]["ssl_pinning"] == "found"


def test_missing_target_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2
    assert "one of --apk or --package is required" in capsys.readouterr().err


def test_missing_apk_file_returns_2(tmp_path, capsys):
    assert main(["--apk", str(tmp_path / "nope.apk")]) == 2
    assert "error:" in capsys.readouterr().err


def test_bad_rules_file_returns_2(manifest_apk, tmp_path, capsys):
    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "checks": [
                    {
                        "id": "x",
                        "title": "x",
                        "description": "x",
                        "limitations": "x",
                        "signals": [],
                    }
                ],
            }
        )
    )
    assert main(["--apk", str(manifest_apk), "--rules", str(rules)]) == 0

    rules.write_text("{")
    assert main(["--apk", str(manifest_apk), "--rules", str(rules)]) == 2
    assert "error:" in capsys.readouterr().err


def test_manifest_without_package_prints_sha(negative_apk, capsys):
    assert main(["--apk", str(negative_apk)]) == 0
    out = capsys.readouterr().out
    assert "fandraudit" in out
    assert "sha256 " in out


def test_default_rules_path_is_inside_package():
    from fandraudit.cli import _default_rules_path

    path = _default_rules_path()
    assert path.is_file()
    assert Path(path).name == "rules.json"
    assert sample_manifest()  # fixture helper import is exercised
