from __future__ import annotations

import json

from fandraudit.apk import load_apk
from fandraudit.assess import DynamicEvent, DynamicResult, merge_results
from fandraudit.report import AUTHORIZED_USE, AuditReport
from fandraudit.rules import (
    FOUND,
    RuleSet,
    build_index,
    coverage_for_apk,
    evaluate_static,
)


def _report(manifest_apk, rules, dynamic=None):
    apk = load_apk(manifest_apk)
    coverage = coverage_for_apk(apk)
    static = evaluate_static(rules, build_index(apk), coverage)
    checks, warnings = merge_results(rules, static, dynamic)
    return AuditReport(
        target=apk,
        checks=checks,
        coverage=coverage,
        rules_sha256="0" * 64,
        command=["fandraudit", "--apk", str(manifest_apk)],
        dynamic=dynamic,
        warnings=warnings,
        generated_at="2026-01-01T00:00:00+00:00",
    )


def test_static_report_dict(manifest_apk, rules):
    report = _report(manifest_apk, rules)
    payload = report.to_dict()
    assert report.mode == "static"
    assert payload["tool"]["name"] == "fandraudit"
    assert payload["generated_at"] == "2026-01-01T00:00:00+00:00"
    assert payload["authorized_use"] == AUTHORIZED_USE
    assert payload["target"]["package"] == "com.example.auditfixture"
    assert payload["summary"] == {
        "root_detection": FOUND,
        "anti_debug": FOUND,
        "ssl_pinning": FOUND,
        "signature_verification": FOUND,
    }
    assert payload["dynamic"] is None
    assert len(payload["checks"]) == 4
    assert payload["coverage"]["dex_files"] == 1


def test_json_round_trip(manifest_apk, rules):
    report = _report(manifest_apk, rules)
    payload = json.loads(report.to_json())
    assert payload["summary"] == report.summary()
    assert payload["ruleset_sha256"] == "0" * 64
    assert json.loads(report.to_json())["checks"][0]["title"]


def test_markdown_static_report(manifest_apk, rules):
    text = _report(manifest_apk, rules).to_markdown()
    assert text.startswith("# fandraudit report — com.example.auditfixture")
    assert "mode: static" in text
    assert AUTHORIZED_USE in text
    assert "## Target" in text
    assert "## Summary" in text
    assert "| `root_detection` | **found** | high | no |" in text
    assert "### Static signals" in text
    # Static-only runs must not claim a runtime session observed nothing.
    assert "None captured for this check in this session." not in text
    assert "Static analysis only; no device session was requested." in text
    assert "```sh" in text


def test_markdown_connected_session_with_no_events(manifest_apk, rules):
    dynamic = DynamicResult(attempted=True, connected=True, package="com.example.auditfixture")
    text = _report(manifest_apk, rules, dynamic).to_markdown()
    assert "mode: static + dynamic" in text
    assert text.count("None captured for this check in this session.") == 4
    assert "| Connected | <code>True</code> |" in text


def test_markdown_failed_session(manifest_apk, rules):
    dynamic = DynamicResult(
        attempted=True,
        connected=False,
        package="com.example.auditfixture",
        errors=["cannot reach frida-server"],
    )
    text = _report(manifest_apk, rules, dynamic).to_markdown()
    assert "mode: static + dynamic (not connected)" in text
    assert "cannot reach frida-server" in text
    assert "None captured for this check in this session." not in text


def test_markdown_renders_runtime_event_and_stack(manifest_apk, rules):
    dynamic = DynamicResult(
        attempted=True,
        connected=True,
        events=[
            DynamicEvent(
                check="root_detection",
                signal="root_binary_paths",
                source="java",
                hook="java.io.File.exists",
                detail="/system/xbin/su -> true",
                stack=["at com.example.MainActivity.onCreate(MainActivity.java:12)"],
            )
        ],
    )
    text = _report(manifest_apk, rules, dynamic).to_markdown()
    assert "### Runtime observations" in text
    assert "`root_binary_paths` via `java.io.File.exists`" in text
    assert "MainActivity.onCreate" in text
    assert "| `root_detection` | **found** | high | yes |" in text


def test_warnings_render(manifest_apk, rules):
    report = _report(manifest_apk, rules)
    report.warnings.append("synthetic warning")
    assert "## Warnings" in report.to_markdown()
    assert "- synthetic warning" in report.to_markdown()


def test_target_without_package_falls_back_to_filename(tmp_path, rules):
    path = tmp_path / "mystery.apk"
    path.write_bytes(b"not a zip")
    apk = load_apk(path)
    report = AuditReport(
        target=apk,
        checks=[],
        coverage=coverage_for_apk(apk),
        rules_sha256="0" * 64,
        command=[],
    )
    text = report.to_markdown()
    assert "mystery.apk" in text
    assert report.summary() == {}
    assert isinstance(report.checks, list)
    assert isinstance(rules, RuleSet)
