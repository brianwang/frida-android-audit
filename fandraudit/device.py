"""adb helpers used only by device-backed workflows."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path


class DeviceError(RuntimeError):
    pass


def find_adb() -> str:
    candidates = [
        os.environ.get("ADB"),
        shutil.which("adb"),
        str(Path.home() / ".local/opt/platform-tools/adb"),
        str(Path.home() / "Android/Sdk/platform-tools/adb"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise DeviceError("adb not found; set ADB=/path/to/adb or install platform-tools")


class Adb:
    def __init__(self, adb: str | None = None, serial: str | None = None) -> None:
        self.adb = adb or find_adb()
        self.serial = serial or os.environ.get("ANDROID_SERIAL") or None

    def _prefix(self) -> list[str]:
        if self.serial:
            return [self.adb, "-s", self.serial]
        return [self.adb]

    def run(self, *args: str, timeout: float = 30.0, check: bool = False):
        result = subprocess.run(
            [*self._prefix(), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if check and result.returncode != 0:
            raise DeviceError(
                f"adb {' '.join(args)} failed ({result.returncode}): "
                f"{(result.stderr or result.stdout).strip()}"
            )
        return result

    def devices(self) -> list[tuple[str, str]]:
        result = self.run("devices")
        out = []
        for line in result.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2:
                out.append((parts[0], parts[1]))
        return out

    def resolve_serial(self) -> str:
        if self.serial:
            return self.serial
        devices = self.devices()
        ready = [serial for serial, state in devices if state == "device"]
        if not ready:
            raise DeviceError("no adb device in 'device' state")
        if len(ready) > 1:
            raise DeviceError(
                "multiple devices attached; pass --serial (found: " + ", ".join(ready) + ")"
            )
        self.serial = ready[0]
        return self.serial

    def shell(self, command: str, timeout: float = 30.0) -> str:
        result = self.run("shell", command, timeout=timeout, check=True)
        return result.stdout.strip()

    def pidof(self, package: str) -> int | None:
        result = self.run("shell", "pidof", package)
        text = result.stdout.strip()
        if result.returncode != 0 or not text:
            return None
        try:
            return int(text.split()[0])
        except ValueError:
            return None

    def pull_package(self, package: str, destination: Path) -> Path:
        paths = self.shell(f"pm path {package}").splitlines()
        remote = next(
            (line.split(":", 1)[1] for line in paths if line.startswith("package:")),
            None,
        )
        if not remote:
            raise DeviceError(f"{package} is not installed (pm path returned nothing)")
        destination.parent.mkdir(parents=True, exist_ok=True)
        self.run("pull", remote, str(destination), timeout=120.0, check=True)
        return destination

    def launch(self, package: str, activity: str | None = None) -> str:
        if activity:
            command = (
                f"am start -n {package}/{activity} "
                # NEW_TASK | MULTIPLE_TASK: start a fresh activity instance so
                # onCreate runs under the hooks.  CLEAR_TASK is avoided because
                # destroying the old activity while the Frida Java bridge is
                # loaded crashes ART on Android 16 (FindFieldJNI).
                "-f 0x18000000"
            )
            self.shell(command, timeout=20.0)
            return command
        command = f"monkey -p {package} -c android.intent.category.LAUNCHER 1"
        self.shell(command, timeout=20.0)
        return command

    def app_uid(self, package: str) -> int | None:
        try:
            text = self.shell(f"dumpsys package {package} | grep userId=", timeout=20.0)
        except DeviceError:
            return None
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("userId="):
                try:
                    return int(line.split("=", 1)[1])
                except ValueError:
                    return None
        return None
