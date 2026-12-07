"""Device-backed runtime observation through a Frida agent.

Frida 17 no longer exposes the global ``Java`` bridge to plain scripts, so the
agent is a TypeScript bundle that imports ``frida-java-bridge``; see
``agent/audit.ts`` and ``scripts/build-agent.sh``.
"""

from __future__ import annotations

import contextlib
import hashlib
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from .assess import DynamicEvent, DynamicResult
from .device import Adb, DeviceError

DEFAULT_AGENT = Path(__file__).with_name("agent.bundle.js")


class DynamicError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def run_dynamic(
    package: str,
    serial: str | None = None,
    duration: float = 12.0,
    agent_path: str | Path | None = None,
    activity: str | None = None,
    relaunch: bool = True,
    spawn: bool = False,
    verbose: bool = False,
    adb_path: str | None = None,
) -> DynamicResult:
    try:
        import frida
    except ImportError as exc:  # pragma: no cover - depends on optional extra
        raise DynamicError(
            "the dynamic pass needs frida; install with `pip install 'fandraudit[dynamic]'`"
        ) from exc

    bundle_path = Path(agent_path) if agent_path else DEFAULT_AGENT
    if not bundle_path.is_file():
        raise DynamicError(
            f"agent bundle not found at {bundle_path}; build it with scripts/build-agent.sh"
        )
    source = bundle_path.read_text(encoding="utf-8")

    result = DynamicResult(
        attempted=True,
        package=package,
        serial=serial,
        frida_version=getattr(frida, "__version__", None),
        agent_sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
        started_at=_now(),
    )
    adb = Adb(adb_path, serial)
    try:
        result.serial = adb.resolve_serial()
    except (DeviceError, OSError) as exc:
        result.errors.append(str(exc))
        result.finished_at = _now()
        return result

    device = None
    spawn_pid: int | None = None
    try:
        if spawn:
            # A spawned process is suspended before its Java VM starts, so the
            # agent can be loaded before the first application code runs.  This
            # is the only reliable way to observe checks that kill the app
            # during startup; it also avoids launching it twice.
            device = _get_device(frida, result.serial)
            spawn_pid = device.spawn([package])
            result.pid = spawn_pid
            result.scenario.append(f"frida spawn {package}  # suspended; hooks load before resume")
        else:
            pid = adb.pidof(package)
            if pid is None:
                result.scenario.append(f"{adb.launch(package, activity)}  # start app for attach")
                deadline = time.monotonic() + 10.0
                while pid is None and time.monotonic() < deadline:
                    time.sleep(0.3)
                    pid = adb.pidof(package)
            if pid is None:
                result.errors.append(f"{package} did not start (no pid)")
                result.finished_at = _now()
                return result
            result.pid = pid
    except DynamicError as exc:
        result.errors.append(str(exc))
        result.finished_at = _now()
        return result
    except (DeviceError, OSError) as exc:
        result.errors.append(str(exc))
        result.finished_at = _now()
        return result

    events: list[DynamicEvent] = []
    ready = threading.Event()
    state = {"hooks": 0, "java": None, "android": None, "fatal": None}
    lock = threading.Lock()
    seen: set[tuple[str, str, str]] = set()
    detached = threading.Event()

    def on_message(message, data):  # pragma: no cover - device callback
        if message.get("type") == "send":
            payload = message.get("payload") or {}
            kind = payload.get("type")
            if kind == "ready":
                state["hooks"] = int(payload.get("hooks") or 0)
                state["java"] = payload.get("java")
                state["android"] = payload.get("android")
                ready.set()
            elif kind == "event":
                event = _event(payload)
                if event is None:
                    return
                key = (event.check, event.signal, event.detail)
                with lock:
                    if key in seen:
                        return
                    seen.add(key)
                    events.append(event)
                if verbose:
                    print(f"[dynamic] {event.check}/{event.signal}: {event.detail}")
            elif kind == "fatal":
                with lock:
                    state["fatal"] = str(payload.get("message") or "agent fatal")
                    result.errors.append(f"agent fatal: {state['fatal']}")
                ready.set()
            elif kind == "hook_error":
                with lock:
                    text = f"hook not installed: {payload.get('hook')} ({payload.get('message')})"
                    if text not in result.errors:
                        result.errors.append(text)
        elif message.get("type") == "error":
            with lock:
                result.errors.append(
                    message.get("stack") or message.get("description") or str(message)
                )

    def on_detached(reason, crash):  # pragma: no cover - device callback
        detached.set()
        with lock:
            text = f"session detached: {reason}"
            if crash:
                text += f" ({crash})"
            result.errors.append(text)

    session = None
    script = None
    resumed = False
    session_started = time.monotonic()
    try:
        if device is None:
            device = _get_device(frida, result.serial)
        session = device.attach(result.pid)
        session.on("detached", on_detached)
        script = session.create_script(source, name="fandraudit-agent")
        script.on("message", on_message)
        script.load()
        try:
            script.exports_sync.start({"package": package, "duration": duration})
        except Exception as exc:  # frida raises its own error type
            raise DynamicError(f"agent start failed: {exc}") from exc

        if spawn_pid is not None:
            # The Java VM only starts after resume; the agent's Java.perform
            # then installs hooks while the app is still initialising.
            device.resume(spawn_pid)
            resumed = True

        if not ready.wait(timeout=10.0):
            result.errors.append("agent did not report ready within 10s")
        elif state["fatal"] is None:
            result.hooks_installed = state["hooks"]
            result.connected = True

        if relaunch and activity and spawn_pid is None and not detached.is_set():
            try:
                result.scenario.append(
                    f"{adb.launch(package, activity)}  # relaunch activity under hooks"
                )
            except (DeviceError, OSError) as exc:
                result.errors.append(f"activity relaunch failed: {exc}")

        deadline = time.monotonic() + max(1.0, duration)
        while time.monotonic() < deadline and not detached.is_set():
            time.sleep(0.2)
    except DynamicError as exc:
        result.errors.append(str(exc))
    except Exception as exc:  # pragma: no cover - frida raises its own types
        result.errors.append(f"{type(exc).__name__}: {exc}")
    finally:
        if script is not None:
            with contextlib.suppress(Exception):
                script.exports_sync.stop()
            with contextlib.suppress(Exception):
                script.unload()
        if session is not None:
            with contextlib.suppress(Exception):
                session.detach()
        if spawn_pid is not None and not resumed and device is not None:
            # Setup failed before resume; do not leave a suspended process.
            with contextlib.suppress(Exception):
                device.kill(spawn_pid)
        result.finished_at = _now()
        # Report what actually happened, not what was requested: a crashed or
        # detached session often ends well before the observation window does.
        result.duration_s = time.monotonic() - session_started

    with lock:
        result.events = list(events)
    if events and not result.connected:
        result.connected = True
    return result


def _get_device(frida, serial: str | None):  # pragma: no cover - device only
    errors = []
    if serial:
        try:
            return frida.get_device(serial, timeout=10)
        except Exception as exc:
            errors.append(f"frida.get_device({serial}): {exc}")
    try:
        return frida.get_usb_device(timeout=10)
    except Exception as exc:
        errors.append(f"frida.get_usb_device: {exc}")
    raise DynamicError("cannot reach frida-server; " + "; ".join(errors))


def _event(payload: dict) -> DynamicEvent | None:
    check = payload.get("check")
    signal = payload.get("signal")
    if not isinstance(check, str) or not isinstance(signal, str):
        return None
    stack = payload.get("stack")
    if not isinstance(stack, list):
        stack = []
    try:
        timestamp = float(payload.get("ts") or 0.0)
    except (TypeError, ValueError):
        timestamp = 0.0
    return DynamicEvent(
        check=check,
        signal=signal,
        source=str(payload.get("source") or "java"),
        hook=str(payload.get("hook") or "unknown"),
        detail=str(payload.get("detail") or "")[:1000],
        stack=[str(line)[:300] for line in stack[:8]],
        timestamp=timestamp,
    )
