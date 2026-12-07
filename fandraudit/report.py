"""JSON and Markdown report rendering."""

from __future__ import annotations

import html
import json
import platform
from dataclasses import dataclass
from datetime import datetime, timezone

from . import TOOL_NAME, __version__
from .apk import ApkInfo
from .assess import CheckResult, DynamicResult
from .rules import Coverage

AUTHORIZED_USE = (
    "This report was produced for an authorized security assessment of the "
    "listed application. Only run fandraudit against applications you own or "
    "have explicit written permission to test."
)


@dataclass
class AuditReport:
    target: ApkInfo
    checks: list[CheckResult]
    coverage: Coverage
    rules_sha256: str
    command: list[str]
    dynamic: DynamicResult | None = None
    warnings: list[str] | None = None
    generated_at: str | None = None

    def __post_init__(self) -> None:
        if self.generated_at is None:
            self.generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if self.warnings is None:
            self.warnings = []

    @property
    def mode(self) -> str:
        if self.dynamic is None:
            return "static"
        if not self.dynamic.connected:
            return "static + dynamic (not connected)"
        return "static + dynamic"

    def summary(self) -> dict[str, str]:
        return {check.check_id: check.status for check in self.checks}

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": {"name": TOOL_NAME, "version": __version__},
            "generated_at": self.generated_at,
            "mode": self.mode,
            "authorized_use": AUTHORIZED_USE,
            "command": list(self.command),
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
            },
            "ruleset_sha256": self.rules_sha256,
            "target": _target_dict(self.target),
            "summary": self.summary(),
            "checks": [check.as_dict() for check in self.checks],
            "coverage": self.coverage.as_dict(),
            "dynamic": self.dynamic.as_dict() if self.dynamic else None,
            "warnings": list(self.warnings),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n"

    def to_markdown(self) -> str:
        lines: list[str] = []
        name = self.target.package or self.target.path.name
        lines.append(f"# fandraudit report — {name}")
        lines.append("")
        lines.append(
            f"Generated {self.generated_at} by {TOOL_NAME} {__version__} · mode: {self.mode}"
        )
        lines.append("")
        lines.append(f"> {AUTHORIZED_USE}")
        lines.append("")

        lines.append("## Target")
        lines.append("")
        lines.append("| Field | Value |")
        lines.append("| --- | --- |")
        for label, value in _target_rows(self.target):
            lines.append(f"| {label} | {_cell(str(value))} |")
        lines.append("")

        lines.append("## Summary")
        lines.append("")
        lines.append("| Check | Verdict | Confidence | Runtime evidence |")
        lines.append("| --- | --- | --- | --- |")
        for check in self.checks:
            runtime = "yes" if check.dynamic_events else "no"
            lines.append(
                f"| `{check.check_id}` | **{check.status}** | {check.confidence} | {runtime} |"
            )
        lines.append("")
        lines.append(
            "`found` means the protection's capability was observed; `not-found` "
            "means no signal matched a parsed artifact; `inconclusive` means a "
            "single weak signal or incomplete coverage. See each section for why."
        )
        lines.append("")

        runtime_connected = self.dynamic is not None and self.dynamic.connected
        for check in self.checks:
            _render_check(lines, check, runtime_connected)
        _render_dynamic(lines, self.dynamic)
        _render_coverage(lines, self.coverage)
        if self.warnings:
            lines.append("## Warnings")
            lines.append("")
            for warning in self.warnings:
                lines.append(f"- {warning}")
            lines.append("")

        lines.append("## Reproduce")
        lines.append("")
        lines.append("```sh")
        lines.append(" ".join(_shell_quote(part) for part in self.command))
        lines.append("```")
        lines.append("")
        return "\n".join(lines)


def _render_check(lines: list[str], check: CheckResult, runtime_connected: bool) -> None:
    lines.append(f"## {check.title} (`{check.check_id}`)")
    lines.append("")
    lines.append(f"**Verdict: {check.status}** · confidence: {check.confidence}")
    lines.append("")
    lines.append(check.description)
    lines.append("")

    if check.static.hits:
        lines.append("### Static signals")
        lines.append("")
        lines.append("| Signal | Strength | Source | Location | Evidence |")
        lines.append("| --- | --- | --- | --- | --- |")
        for hit in check.static.hits:
            for item in hit.items[:3]:
                lines.append(
                    f"| `{hit.signal_id}` | {hit.strength} | {item.source} | "
                    f"{_cell(item.location)} | {_cell(item.text, 180)} |"
                )
        lines.append("")
    else:
        lines.append("### Static signals")
        lines.append("")
        lines.append("No static signal matched.")
        lines.append("")

    if check.dynamic_events:
        lines.append("### Runtime observations")
        lines.append("")
        for event in check.dynamic_events:
            lines.append(f"- `{event.signal}` via `{event.hook}` — {event.detail}")
            if event.stack:
                lines.append("")
                lines.append(_code_block("\n".join(event.stack[:8]), "text"))
                lines.append("")
        lines.append("")
    elif runtime_connected:
        lines.append("### Runtime observations")
        lines.append("")
        lines.append("None captured for this check in this session.")
        lines.append("")

    if check.notes:
        lines.append("### Notes")
        lines.append("")
        for note in check.notes:
            lines.append(f"- {note}")
        lines.append("")

    lines.append("### Limitations")
    lines.append("")
    lines.append(check.limitations)
    lines.append("")


def _render_dynamic(lines: list[str], dynamic: DynamicResult | None) -> None:
    lines.append("## Runtime session")
    lines.append("")
    if dynamic is None:
        lines.append("Static analysis only; no device session was requested.")
        lines.append("")
        return
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    rows = [
        ("Attempted", dynamic.attempted),
        ("Connected", dynamic.connected),
        ("Package", dynamic.package),
        ("PID", dynamic.pid),
        ("Serial", dynamic.serial),
        ("Duration", f"{dynamic.duration_s:.1f}s"),
        ("Frida", dynamic.frida_version),
        ("Hooks installed", dynamic.hooks_installed),
        ("Agent SHA-256", dynamic.agent_sha256),
        ("Events", len(dynamic.events)),
    ]
    for label, value in rows:
        lines.append(f"| {label} | {_cell(_none(value))} |")
    lines.append("")
    if dynamic.scenario:
        lines.append("Scenario steps:")
        lines.append("")
        for step in dynamic.scenario:
            lines.append(f"1. `{step}`")
        lines.append("")
    if dynamic.errors:
        lines.append("Errors:")
        lines.append("")
        for error in dynamic.errors:
            lines.append(f"- {error}")
        lines.append("")


def _render_coverage(lines: list[str], coverage: Coverage) -> None:
    lines.append("## Coverage")
    lines.append("")
    lines.append("| Artifact | Count |")
    lines.append("| --- | --- |")
    rows = [
        ("DEX files", coverage.dex_files),
        ("Classes", coverage.classes),
        ("Methods", coverage.methods),
        ("Fields", coverage.fields),
        ("Native libraries", coverage.native_libs),
        ("Resource XML files", coverage.resource_xml),
        ("AndroidManifest.xml parsed", "yes" if coverage.manifest else "no"),
    ]
    for label, value in rows:
        lines.append(f"| {label} | {value} |")
    lines.append("")
    if coverage.errors:
        lines.append("Parse errors:")
        lines.append("")
        for error in coverage.errors:
            lines.append(f"- {error}")
        lines.append("")
    lines.append(
        "Static coverage is limited to the tables above. Bytecode is not "
        "decompiled, so a check assembled from computed values or hidden behind "
        "reflection can be missed; native code is searched as ASCII strings only."
    )
    lines.append("")


def _target_dict(apk: ApkInfo) -> dict[str, object]:
    return {
        "file": apk.path.name,
        "sha256": apk.sha256,
        "size": apk.size,
        "package": apk.package,
        "version_name": apk.version_name,
        "version_code": apk.version_code,
        "min_sdk": apk.min_sdk,
        "target_sdk": apk.target_sdk,
        "debuggable": apk.debuggable,
        "permissions": list(apk.permissions),
        "activities": list(apk.activities),
        "native_libs": len(apk.native_libs),
        "errors": list(apk.errors),
    }


def _target_rows(apk: ApkInfo) -> list[tuple[str, object]]:
    rows: list[tuple[str, object]] = [
        ("File", apk.path.name),
        ("SHA-256", apk.sha256),
        ("Size", f"{apk.size} bytes"),
        ("Package", _none(apk.package)),
        ("Version", f"{_none(apk.version_name)} ({_none(apk.version_code)})"),
        ("SDK", f"min {_none(apk.min_sdk)} / target {_none(apk.target_sdk)}"),
        ("Debuggable", _none(apk.debuggable)),
        ("Native libs", len(apk.native_libs)),
    ]
    if apk.permissions:
        rows.append(("Permissions", ", ".join(apk.permissions)))
    if apk.activities:
        rows.append(("Activities", ", ".join(apk.activities[:8])))
    return rows


def _cell(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return "<code>" + html.escape(text, quote=False) + "</code>"


def _code_block(text: str, language: str) -> str:
    longest = 0
    run = 0
    for char in text:
        if char == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    fence = "`" * max(3, longest + 1)
    return f"{fence}{language}\n{text}\n{fence}"


def _none(value: object) -> str:
    return "—" if value is None or value == "" else str(value)


def _shell_quote(part: str) -> str:
    if not part:
        return "''"
    if all(c.isalnum() or c in "-_./=:@" for c in part):
        return part
    return "'" + part.replace("'", "'\\''") + "'"
