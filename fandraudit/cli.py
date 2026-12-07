"""Command-line entry point."""

from __future__ import annotations

import argparse
import hashlib
import sys
import tempfile
from pathlib import Path

from . import TOOL_NAME, __version__
from .apk import load_apk
from .assess import merge_results
from .device import Adb, DeviceError
from .dynamic import DynamicError, run_dynamic
from .report import AuditReport
from .rules import (
    FOUND,
    RuleError,
    build_index,
    coverage_for_apk,
    evaluate_static,
    load_rules,
)
from .selftest import run_self_test


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "White-hat Android protection audit: root detection, anti-debug, "
            "SSL pinning and signature verification. Only test apps you own "
            "or are authorized to assess."
        ),
    )
    parser.add_argument("--apk", type=Path, help="APK file to inspect")
    parser.add_argument(
        "--package",
        help="installed package name; pulled from the device when --apk is absent",
    )
    parser.add_argument("--serial", help="adb serial (default: the only attached device)")
    parser.add_argument(
        "--dynamic",
        action="store_true",
        help="attach a Frida agent to the running app and record runtime observations",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=12.0,
        help="seconds to observe after the agent is ready (default: 12)",
    )
    parser.add_argument(
        "--activity",
        help="activity used to re-run onCreate once hooks are installed "
        "(default: the manifest MAIN activity)",
    )
    parser.add_argument(
        "--spawn",
        action="store_true",
        help="spawn the app suspended and install hooks before it starts "
        "(needed when the app exits during startup); implies no relaunch",
    )
    parser.add_argument(
        "--no-relaunch",
        action="store_true",
        help="do not restart the activity after attaching",
    )
    parser.add_argument(
        "--report",
        type=Path,
        help="directory for report.md and report.json",
    )
    parser.add_argument("--rules", type=Path, help="alternative rules.json")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run the detectors against generated positive and negative controls",
    )
    parser.add_argument(
        "--verbose", action="store_true", help="print runtime events as they arrive"
    )
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.self_test:
        result = run_self_test(args.rules)
        for line in result.lines:
            print(line)
        return 0 if result.ok else 3

    if not args.apk and not args.package:
        parser.error("one of --apk or --package is required")

    rules_path = args.rules or _default_rules_path()
    try:
        rules = load_rules(rules_path)
    except RuleError as exc:
        print(f"{TOOL_NAME}: error: {exc}", file=sys.stderr)
        return 2

    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        apk_path = args.apk
        if apk_path is None:
            assert args.package
            temp_dir = tempfile.TemporaryDirectory(prefix="fandraudit-apk-")
            adb = Adb(serial=args.serial)
            adb.resolve_serial()
            apk_path = adb.pull_package(args.package, Path(temp_dir.name) / f"{args.package}.apk")
        apk = load_apk(apk_path)
        coverage = coverage_for_apk(apk)
        static_results = evaluate_static(rules, build_index(apk), coverage)

        dynamic = None
        if args.dynamic:
            package = args.package or apk.package
            if not package:
                raise DynamicError(
                    "--dynamic needs a package name; pass --package or use an APK "
                    "whose manifest declares one"
                )
            dynamic = run_dynamic(
                package,
                serial=args.serial,
                duration=args.duration,
                activity=args.activity or apk.main_activity,
                relaunch=not args.no_relaunch,
                spawn=args.spawn,
                verbose=args.verbose,
            )

        checks, warnings = merge_results(rules, static_results, dynamic)
        forwarded = argv if argv is not None else sys.argv[1:]
        command = [TOOL_NAME, *forwarded]
        report = AuditReport(
            target=apk,
            checks=checks,
            coverage=coverage,
            rules_sha256=hashlib.sha256(Path(rules_path).read_bytes()).hexdigest(),
            command=command,
            dynamic=dynamic,
            warnings=warnings,
        )

        _print_summary(report)
        if args.report:
            args.report.mkdir(parents=True, exist_ok=True)
            (args.report / "report.md").write_text(report.to_markdown(), encoding="utf-8")
            (args.report / "report.json").write_text(report.to_json(), encoding="utf-8")
            print(f"wrote {args.report / 'report.md'}")
            print(f"wrote {args.report / 'report.json'}")
        return 0
    except (DeviceError, DynamicError, OSError, ValueError) as exc:
        print(f"{TOOL_NAME}: error: {exc}", file=sys.stderr)
        return 2
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


def _print_summary(report: AuditReport) -> None:
    target = report.target.package or report.target.path.name
    found = sum(1 for check in report.checks if check.status == FOUND)
    print(f"{TOOL_NAME} {__version__} — {target} [{report.mode}]")
    print(f"sha256 {report.target.sha256}")
    print()
    print(f"{'check':28} {'verdict':14} {'confidence':11} static/dynamic")
    for check in report.checks:
        print(
            f"{check.check_id:28} {check.status:14} {check.confidence:11} "
            f"{len(check.static.hits)}/{len(check.dynamic_events)}"
        )
    print()
    print(f"{found}/{len(report.checks)} protections found")
    if report.dynamic is not None and not report.dynamic.connected:
        print("runtime: not connected (see report errors)")
    if any(check.evidence for check in report.checks):
        print()
        print("evidence (first 2 per check; full list in the report):")
        for check in report.checks:
            for item in check.evidence[:2]:
                text = item.text.splitlines()[0][:100]
                print(f"  {check.check_id}/{item.signal} [{item.origin}] {item.location}: {text}")


def _default_rules_path() -> Path:
    from . import rules as rules_module

    return Path(rules_module.__file__).with_name("rules.json")


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
