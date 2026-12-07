"""Device-backed checks.

These are skipped by default because they need the lab phone with
frida-server running. Enable them with::

    FANDRAUDIT_DEVICE=1 FANDRAUDIT_SERIAL=<serial> \
        python -m pytest tests/test_device.py -v

See README.md "Reproducing on a physical device" for the full procedure.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fandraudit.device import Adb, DeviceError, find_adb

DEVICE = os.environ.get("FANDRAUDIT_DEVICE") == "1"
SERIAL = os.environ.get("FANDRAUDIT_SERIAL")
PACKAGE = os.environ.get("FANDRAUDIT_PACKAGE", "owasp.mstg.uncrackable1")

requires_device = pytest.mark.skipif(
    not DEVICE,
    reason="set FANDRAUDIT_DEVICE=1 with the lab phone attached to run device tests",
)


def test_find_adb_prefers_environment(monkeypatch, tmp_path):
    fake = tmp_path / "adb"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    monkeypatch.setenv("ADB", str(fake))
    assert find_adb() == str(fake)


def test_find_adb_reports_absence(monkeypatch, tmp_path):
    monkeypatch.setenv("ADB", str(tmp_path / "missing"))
    monkeypatch.setattr("shutil.which", lambda _name: None)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
    with pytest.raises(DeviceError, match="adb not found"):
        find_adb()


def test_resolve_serial_requires_exactly_one_device():
    adb = Adb.__new__(Adb)
    adb.serial = None
    adb.devices = lambda: [("a", "device"), ("b", "device")]
    with pytest.raises(DeviceError, match="multiple devices"):
        adb.resolve_serial()

    adb.devices = lambda: [("a", "offline")]
    with pytest.raises(DeviceError, match="no adb device"):
        adb.resolve_serial()

    adb.devices = lambda: [("a", "device")]
    assert adb.resolve_serial() == "a"


@requires_device
def test_device_is_attached_and_rooted():
    adb = Adb(serial=SERIAL)
    assert adb.resolve_serial()
    assert adb.shell("su -c id").startswith("uid=0(root)")


@requires_device
def test_target_package_is_installed():
    adb = Adb(serial=SERIAL)
    assert adb.pidof(PACKAGE) is not None or adb.shell(f"pm path {PACKAGE}").startswith("package:")


@requires_device
def test_frida_server_is_running():
    adb = Adb(serial=SERIAL)
    processes = adb.run("shell", "ps -A").stdout
    assert "frida-server" in processes
