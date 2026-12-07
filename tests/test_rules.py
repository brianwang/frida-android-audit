from __future__ import annotations

import json
from pathlib import Path

import pytest
from fandraudit.apk import load_apk
from fandraudit.rules import (
    FOUND,
    INCONCLUSIVE,
    NOT_FOUND,
    CheckRule,
    Coverage,
    IndexItem,
    RuleError,
    RuleSet,
    SignalRule,
    build_index,
    coverage_for_apk,
    evaluate_static,
    load_rules,
)


def _evaluate(rules, items, coverage=None):
    index: dict[str, list[IndexItem]] = {}
    for source, text in items:
        index.setdefault(source, []).append(IndexItem(source, f"{source}[0]", text))
    return evaluate_static(rules, index, coverage or Coverage(dex_files=1))


def test_ruleset_shape(rules):
    assert [check.id for check in rules.checks] == [
        "root_detection",
        "anti_debug",
        "ssl_pinning",
        "signature_verification",
    ]
    assert all(check.signals for check in rules.checks)


def test_strong_signal_wins(rules):
    results = _evaluate(rules, [("dex_string", "/system/xbin/daemonsu")])
    root = next(result for result in results if result.check_id == "root_detection")
    assert root.status == FOUND
    assert root.confidence == "high"
    assert root.hits[0].signal_id == "root_binary_paths"


def test_single_weak_signal_is_inconclusive(rules):
    results = _evaluate(rules, [("dex_field", "Landroid/os/Build;->TAGS")])
    root = next(result for result in results if result.check_id == "root_detection")
    assert root.status == INCONCLUSIVE
    assert root.confidence == "low"


def test_two_weak_signals_are_found(rules):
    results = _evaluate(
        rules,
        [
            ("dex_field", "Landroid/os/Build;->TAGS"),
            ("dex_method", "Ljava/lang/Runtime;->exec"),
        ],
    )
    root = next(result for result in results if result.check_id == "root_detection")
    assert root.status == FOUND
    assert root.confidence == "medium"


def test_no_signals_is_not_found(rules):
    results = _evaluate(rules, [("dex_string", "hello world")])
    assert {result.check_id: result.status for result in results} == {
        "root_detection": NOT_FOUND,
        "anti_debug": NOT_FOUND,
        "ssl_pinning": NOT_FOUND,
        "signature_verification": NOT_FOUND,
    }


def test_parse_failure_without_dex_is_inconclusive(rules):
    coverage = Coverage(dex_files=0, errors=["classes.dex parse failed"])
    results = evaluate_static(rules, {}, coverage)
    assert all(result.status == INCONCLUSIVE for result in results)


def test_any_all_none_semantics():
    def check(any_p=(), all_p=(), none_p=()):
        signal = SignalRule(
            id="s",
            title="t",
            strength="strong",
            description="d",
            sources=("dex_string",),
            any_patterns=tuple(any_p),
            all_patterns=tuple(all_p),
            none_patterns=tuple(none_p),
        )
        return RuleSet(
            schema_version=1,
            checks=(CheckRule("c", "c", "d", "l", (signal,)),),
        )

    def status(rule_set, text):
        index = {"dex_string": [IndexItem("dex_string", "loc", text)]}
        return evaluate_static(rule_set, index, Coverage(dex_files=1))[0].status

    assert status(check(any_p=("foo",), all_p=("bar",)), "foo bar") == FOUND
    assert status(check(any_p=("foo",), all_p=("bar",)), "foo") == NOT_FOUND
    assert status(check(any_p=("foo",), none_p=("baz",)), "foo baz") == NOT_FOUND
    assert status(check(any_p=("foo",), none_p=("baz",)), "foo") == FOUND


def test_bad_schema_and_regex_are_rejected(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"schema_version": 99, "checks": []}))
    with pytest.raises(RuleError):
        load_rules(path)

    signal = SignalRule("s", "t", "strong", "d", ("dex_string",), ("[",), (), ())
    with pytest.raises(RuleError):
        signal.compile()


def test_positive_and_negative_apk(positive_apk, negative_apk, rules):
    positive = load_apk(positive_apk)
    results = evaluate_static(rules, build_index(positive), coverage_for_apk(positive))
    assert [result.status for result in results] == [FOUND, FOUND, FOUND, FOUND]
    assert all(result.evidence for result in results)

    negative = load_apk(negative_apk)
    results = evaluate_static(rules, build_index(negative), coverage_for_apk(negative))
    assert [result.status for result in results] == [NOT_FOUND] * 4


def test_default_rules_file_exists():
    path = Path(__file__).resolve().parents[1] / "fandraudit" / "rules.json"
    assert path.is_file()
