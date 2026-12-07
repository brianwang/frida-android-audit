from __future__ import annotations

from fandraudit.assess import CheckResult, DynamicEvent, DynamicResult, merge_results
from fandraudit.rules import (
    FOUND,
    INCONCLUSIVE,
    NOT_FOUND,
    Coverage,
    Evidence,
    StaticResult,
)


def _static(check_id, status, confidence="high"):
    return StaticResult(
        check_id=check_id,
        status=status,
        confidence=confidence,
        hits=[],
        evidence=[
            Evidence(
                origin="static",
                check=check_id,
                signal="s",
                source="dex_string",
                location="classes.dex#strings[1]",
                text="static evidence",
            )
        ],
        coverage=Coverage(dex_files=1),
    )


def _static_results():
    return [
        _static("root_detection", NOT_FOUND),
        _static("anti_debug", FOUND),
        _static("ssl_pinning", NOT_FOUND),
        _static("signature_verification", INCONCLUSIVE, "low"),
    ]


def test_runtime_event_promotes_to_found(rules):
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
    checks, warnings = merge_results(rules, _static_results(), dynamic)
    root = next(check for check in checks if check.check_id == "root_detection")
    assert root.status == FOUND
    assert root.confidence == "high"
    assert root.static.status == NOT_FOUND
    assert any("static verdict was not-found" in note for note in root.notes)
    assert root.evidence[-1].origin == "dynamic"
    assert "MainActivity.onCreate" in root.evidence[-1].text
    assert warnings == []


def test_missing_runtime_event_never_downgrades_static_found(rules):
    dynamic = DynamicResult(attempted=True, connected=True)
    checks, _ = merge_results(rules, _static_results(), dynamic)
    anti_debug = next(check for check in checks if check.check_id == "anti_debug")
    assert anti_debug.status == FOUND
    assert any("not evidence that the check is absent" in note for note in anti_debug.notes)
    assert any("static evidence only" in note for note in anti_debug.notes)


def test_no_dynamic_pass_keeps_static_verdicts(rules):
    checks, warnings = merge_results(rules, _static_results(), None)
    assert [check.status for check in checks] == [
        NOT_FOUND,
        FOUND,
        NOT_FOUND,
        INCONCLUSIVE,
    ]
    assert all(check.dynamic_events == [] for check in checks)
    assert all(check.notes == [] for check in checks if check.status != FOUND)
    assert warnings == []


def test_unknown_dynamic_check_and_signal_warn(rules):
    dynamic = DynamicResult(
        connected=True,
        events=[
            DynamicEvent("made_up_check", "s", "java", "h", "d"),
            DynamicEvent("root_detection", "made_up_signal", "java", "h", "d"),
        ],
    )
    checks, warnings = merge_results(rules, _static_results(), dynamic)
    assert any("unknown check" in warning for warning in warnings)
    assert any("unknown signal root_detection/made_up_signal" in warning for warning in warnings)
    # The unknown-check event is not attached to any known check, and an
    # unknown signal cannot change a verdict.
    known = [check.check_id for check in checks]
    assert "made_up_check" not in known
    root = next(check for check in checks if check.check_id == "root_detection")
    assert root.status == NOT_FOUND
    assert len(root.dynamic_events) == 1


def test_one_weak_runtime_signal_is_inconclusive(rules):
    dynamic = DynamicResult(
        connected=True,
        events=[
            DynamicEvent(
                check="ssl_pinning",
                signal="ssl_context_init",
                source="java",
                hook="javax.net.ssl.SSLContext.init",
                detail="trustManagers=[X509TrustManagerImpl]",
            )
        ],
    )
    checks, warnings = merge_results(rules, _static_results(), dynamic)
    ssl = next(check for check in checks if check.check_id == "ssl_pinning")
    assert ssl.status == INCONCLUSIVE
    assert ssl.confidence == "low"
    assert any("one weak runtime signal" in note for note in ssl.notes)
    assert warnings == []


def test_two_weak_runtime_signals_promote_to_medium(rules):
    dynamic = DynamicResult(
        connected=True,
        events=[
            DynamicEvent("ssl_pinning", "ssl_context_init", "java", "SSLContext.init", "a"),
            DynamicEvent("ssl_pinning", "hostname_verifier", "java", "setHostnameVerifier", "b"),
        ],
    )
    checks, _ = merge_results(rules, _static_results(), dynamic)
    ssl = next(check for check in checks if check.check_id == "ssl_pinning")
    assert ssl.status == FOUND
    assert ssl.confidence == "medium"
    assert any("weak runtime signals" in note for note in ssl.notes)


def test_weak_runtime_signal_does_not_downgrade_static_found(rules):
    dynamic = DynamicResult(
        connected=True,
        events=[
            DynamicEvent("anti_debug", "application_info_flags", "java", "getApplicationInfo", "x")
        ],
    )
    checks, _ = merge_results(rules, _static_results(), dynamic)
    anti_debug = next(check for check in checks if check.check_id == "anti_debug")
    assert anti_debug.status == FOUND
    assert anti_debug.confidence == "high"
    assert any("weak signals only" in note for note in anti_debug.notes)


def test_strong_runtime_signal_outranks_weak_static(rules):
    dynamic = DynamicResult(
        connected=True,
        events=[
            DynamicEvent("root_detection", "root_binary_paths", "java", "File.exists", "su"),
        ],
    )
    checks, _ = merge_results(rules, _static_results(), dynamic)
    root = next(check for check in checks if check.check_id == "root_detection")
    assert root.status == FOUND
    assert root.confidence == "high"


def test_missing_static_result_warns_and_skips(rules):
    checks, warnings = merge_results(rules, [_static("root_detection", FOUND)], None)
    assert [check.check_id for check in checks] == ["root_detection"]
    assert sum("no static result" in warning for warning in warnings) == 3


def test_events_for_filters_by_check(rules):
    dynamic = DynamicResult(
        events=[
            DynamicEvent("root_detection", "a", "java", "h", "d1"),
            DynamicEvent("anti_debug", "b", "java", "h", "d2"),
        ]
    )
    assert [event.signal for event in dynamic.events_for("root_detection")] == ["a"]
    assert dynamic.events_for("ssl_pinning") == []


def test_dynamic_result_serialization():
    event = DynamicEvent("root_detection", "s", "java", "h", "d", stack=["a", "b"], timestamp=1.5)
    result = DynamicResult(
        attempted=True,
        connected=True,
        package="com.example",
        pid=42,
        events=[event],
        duration_s=12.3456,
    )
    payload = result.as_dict()
    assert payload["event_count"] == 1
    assert payload["duration_s"] == 12.346
    assert payload["events"][0]["stack"] == ["a", "b"]
    assert payload["events"][0]["timestamp"] == 1.5


def test_check_result_serialization_contains_both_signal_lists(rules):
    merged, _ = merge_results(rules, _static_results(), None)
    payload = merged[0].as_dict()
    assert payload["id"] == "root_detection"
    assert payload["static"]["status"] == NOT_FOUND
    assert payload["signals"] == []
    assert isinstance(merged[0], CheckResult)
