from __future__ import annotations

import sys
import types

import pytest
from fandraudit import dynamic as dynamic_module
from fandraudit.dynamic import DEFAULT_AGENT, DynamicError, _event, run_dynamic


@pytest.fixture(autouse=True)
def fake_frida(monkeypatch):
    """The orchestration tests do not need a real Frida install.

    CI installs only the ``dev`` extra, so ``import frida`` would otherwise
    fail before the code under test runs.
    """
    module = types.ModuleType("frida")
    module.__version__ = "test"
    monkeypatch.setitem(sys.modules, "frida", module)
    return module


def test_agent_bundle_is_present():
    assert DEFAULT_AGENT.is_file()
    assert DEFAULT_AGENT.name == "agent.bundle.js"
    source = DEFAULT_AGENT.read_text(encoding="utf-8")
    assert "fandraudit" in source or "rpc" in source


def test_event_normalization():
    event = _event(
        {
            "check": "root_detection",
            "signal": "root_binary_paths",
            "source": "java",
            "hook": "java.io.File.exists",
            "detail": "x" * 2000,
            "stack": ["y" * 500] * 20,
            "ts": "1.25",
        }
    )
    assert event is not None
    assert event.check == "root_detection"
    assert len(event.detail) == 1000
    assert len(event.stack) == 8
    assert all(len(line) == 300 for line in event.stack)
    assert event.timestamp == 1.25


def test_event_defaults_and_rejects_missing_fields():
    event = _event({"check": "anti_debug", "signal": "is_debugger_connected"})
    assert event is not None
    assert event.source == "java"
    assert event.hook == "unknown"
    assert event.detail == ""
    assert event.timestamp == 0.0
    assert _event({"check": "anti_debug"}) is None
    assert _event({"signal": "x"}) is None
    assert _event({"check": 1, "signal": 2}) is None


def test_event_tolerates_bad_timestamp_and_stack():
    event = _event({"check": "c", "signal": "s", "ts": "nope", "stack": "not-a-list"})
    assert event is not None
    assert event.timestamp == 0.0
    assert event.stack == []


def test_missing_agent_bundle_raises(tmp_path):
    with pytest.raises(DynamicError, match="agent bundle not found"):
        run_dynamic("com.example", agent_path=tmp_path / "missing.js")


def test_unreachable_frida_server_is_reported(monkeypatch, tmp_path):
    class FakeAdb:
        def __init__(self, adb=None, serial=None):
            self.serial = serial

        def resolve_serial(self):
            return "emulator-test"

        def pidof(self, package):
            return 1234

        def launch(self, package, activity=None):
            return f"launch {package}"

    monkeypatch.setattr(dynamic_module, "Adb", FakeAdb)
    monkeypatch.setattr(
        dynamic_module,
        "_get_device",
        lambda frida, serial: (_ for _ in ()).throw(DynamicError("no frida-server")),
    )

    result = run_dynamic("com.example", serial="emulator-test", duration=0)
    assert result.attempted is True
    assert result.connected is False
    assert result.pid == 1234
    assert any("no frida-server" in error for error in result.errors)
    assert result.finished_at is not None


def test_unresolved_device_is_reported(monkeypatch):
    class FakeAdb:
        def __init__(self, adb=None, serial=None):
            self.serial = serial

        def resolve_serial(self):
            from fandraudit.device import DeviceError

            raise DeviceError("no adb device in 'device' state")

    monkeypatch.setattr(dynamic_module, "Adb", FakeAdb)
    result = run_dynamic("com.example", duration=0)
    assert result.attempted is True
    assert result.connected is False
    assert result.errors == ["no adb device in 'device' state"]
    assert result.finished_at is not None


def test_agent_path_may_be_a_string(tmp_path):
    agent = tmp_path / "agent.js"
    agent.write_text("// empty agent")
    # A missing adb executable is reported rather than raised, which also
    # proves the string agent path was accepted.
    result = run_dynamic(
        "com.example",
        agent_path=str(agent),
        adb_path=str(tmp_path / "no-such-adb"),
    )
    assert result.attempted is True
    assert result.connected is False
    assert result.errors


def test_spawn_never_launches_with_am_start_and_kills_unresumed(monkeypatch):
    class FakeAdb:
        def __init__(self, adb=None, serial=None):
            self.serial = serial

        def resolve_serial(self):
            return "emulator-test"

        def pidof(self, package):
            raise AssertionError("--spawn must not resolve a pid with adb")

        def launch(self, package, activity=None):
            raise AssertionError("--spawn must not launch with am start")

    class FakeDevice:
        def __init__(self):
            self.spawned = []
            self.killed = []

        def spawn(self, argv):
            self.spawned.append(argv)
            return 4321

        def attach(self, pid):
            raise RuntimeError("attach failed: test")

        def kill(self, pid):
            self.killed.append(pid)

    device = FakeDevice()
    monkeypatch.setattr(dynamic_module, "Adb", FakeAdb)
    monkeypatch.setattr(dynamic_module, "_get_device", lambda frida, serial: device)

    result = run_dynamic("com.example", serial="emulator-test", duration=0, spawn=True)

    assert device.spawned == [["com.example"]]
    assert result.pid == 4321
    assert result.connected is False
    assert any("attach failed" in error for error in result.errors)
    # Setup failed before resume: the suspended process must not be left behind.
    assert device.killed == [4321]
    assert any(step.startswith("frida spawn com.example") for step in result.scenario)
