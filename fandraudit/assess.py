"""Static and dynamic observations merged into one per-check verdict."""

from __future__ import annotations

from dataclasses import dataclass, field

from .rules import (
    FOUND,
    INCONCLUSIVE,
    Evidence,
    RuleSet,
    StaticResult,
)


@dataclass
class DynamicEvent:
    check: str
    signal: str
    source: str
    hook: str
    detail: str
    stack: list[str] = field(default_factory=list)
    timestamp: float = 0.0

    def as_dict(self) -> dict[str, object]:
        return {
            "check": self.check,
            "signal": self.signal,
            "source": self.source,
            "hook": self.hook,
            "detail": self.detail,
            "stack": list(self.stack),
            "timestamp": self.timestamp,
        }

    def as_evidence(self) -> Evidence:
        text = self.detail
        if self.stack:
            text += "\n" + "\n".join(self.stack[:6])
        return Evidence(
            origin="dynamic",
            check=self.check,
            signal=self.signal,
            source=self.source,
            location=self.hook,
            text=text,
        )


@dataclass
class DynamicResult:
    attempted: bool = False
    connected: bool = False
    package: str | None = None
    pid: int | None = None
    serial: str | None = None
    duration_s: float = 0.0
    frida_version: str | None = None
    agent_sha256: str | None = None
    events: list[DynamicEvent] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    hooks_installed: int = 0
    scenario: list[str] = field(default_factory=list)
    started_at: str | None = None
    finished_at: str | None = None

    def events_for(self, check_id: str) -> list[DynamicEvent]:
        return [event for event in self.events if event.check == check_id]

    def as_dict(self) -> dict[str, object]:
        return {
            "attempted": self.attempted,
            "connected": self.connected,
            "package": self.package,
            "pid": self.pid,
            "serial": self.serial,
            "duration_s": round(self.duration_s, 3),
            "frida_version": self.frida_version,
            "agent_sha256": self.agent_sha256,
            "hooks_installed": self.hooks_installed,
            "scenario": list(self.scenario),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "event_count": len(self.events),
            "events": [event.as_dict() for event in self.events],
            "errors": list(self.errors),
        }


@dataclass
class CheckResult:
    check_id: str
    title: str
    description: str
    limitations: str
    status: str
    confidence: str
    static: StaticResult
    dynamic_events: list[DynamicEvent]
    evidence: list[Evidence]
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "id": self.check_id,
            "title": self.title,
            "description": self.description,
            "limitations": self.limitations,
            "status": self.status,
            "confidence": self.confidence,
            "signals": self.static.as_dict()["signals"],
            "static": self.static.as_dict(),
            "dynamic_events": [event.as_dict() for event in self.dynamic_events],
            "evidence": [item.as_dict() for item in self.evidence],
            "notes": list(self.notes),
        }


def merge_results(
    rules: RuleSet,
    static_results: list[StaticResult],
    dynamic: DynamicResult | None = None,
) -> tuple[list[CheckResult], list[str]]:
    """Combine static verdicts with runtime observations.

    A runtime observation is proof that the protection executed, so it wins
    over a static verdict.  Its absence proves nothing, so it never turns a
    static ``found`` into ``not-found``.
    """
    warnings: list[str] = []
    by_id = {result.check_id: result for result in static_results}
    known_signals = {check.id: {s.id for s in check.signals} for check in rules.checks}

    if dynamic is not None:
        for event in dynamic.events:
            if event.check not in known_signals:
                warnings.append(f"dynamic event references unknown check {event.check!r}")
            elif event.signal not in known_signals[event.check]:
                warnings.append(
                    f"dynamic event references unknown signal {event.check}/{event.signal}"
                )

    merged: list[CheckResult] = []
    for check in rules.checks:
        static = by_id.get(check.id)
        if static is None:
            warnings.append(f"no static result for check {check.id!r}")
            continue
        events = dynamic.events_for(check.id) if dynamic else []
        evidence = list(static.evidence) + [event.as_evidence() for event in events]
        notes: list[str] = []

        # A runtime observation only outranks the static verdict when the
        # signal is defined as strong for this check.  Weak runtime signals
        # (e.g. "SSLContext.init was called") prove less than their name
        # suggests and must not turn every networked app into "pinned".
        strength_by_signal = {signal.id: signal.strength for signal in check.signals}
        strong_events = [
            event for event in events if strength_by_signal.get(event.signal) == "strong"
        ]
        weak_signals = {
            event.signal
            for event in events
            if event.signal in strength_by_signal and strength_by_signal[event.signal] != "strong"
        }

        if strong_events:
            status, confidence = FOUND, "high"
        elif static.status == FOUND:
            status, confidence = static.status, static.confidence
            if events:
                notes.append(
                    "Runtime observations were weak signals only; the verdict still rests "
                    "on the static evidence."
                )
        elif len(weak_signals) >= 2:
            status, confidence = FOUND, "medium"
        elif len(weak_signals) == 1:
            status, confidence = INCONCLUSIVE, "low"
            notes.append(
                "Only one weak runtime signal was observed ("
                f"{next(iter(weak_signals))}); that is not enough to confirm the protection."
            )
        else:
            status, confidence = static.status, static.confidence

        if status == FOUND and static.status != FOUND:
            notes.append(
                "Runtime observation confirmed this protection even though the "
                f"static verdict was {static.status}."
            )
        if status == FOUND and confidence == "medium" and len(weak_signals) >= 2:
            notes.append(
                "Verdict rests on two or more independent weak runtime signals; no "
                "strong runtime signal was observed."
            )

        if not events:
            if dynamic and dynamic.connected:
                notes.append(
                    "No runtime observation for this check in this session; this is "
                    "not evidence that the check is absent."
                )
            if static.status == FOUND:
                notes.append(
                    "Verdict rests on static evidence only; no runtime confirmation was captured."
                )

        merged.append(
            CheckResult(
                check_id=check.id,
                title=check.title,
                description=check.description,
                limitations=check.limitations,
                status=status,
                confidence=confidence,
                static=static,
                dynamic_events=events,
                evidence=evidence,
                notes=notes,
            )
        )
    return merged, warnings
