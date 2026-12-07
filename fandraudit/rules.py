"""Detection-rule loading, static index building and evaluation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .apk import ApkInfo

FOUND = "found"
NOT_FOUND = "not-found"
INCONCLUSIVE = "inconclusive"

_DEFAULT_RULES = Path(__file__).with_name("rules.json")
_EVIDENCE_PER_SIGNAL = 6


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class SignalRule:
    id: str
    title: str
    strength: str
    description: str
    sources: tuple[str, ...]
    any_patterns: tuple[str, ...]
    all_patterns: tuple[str, ...]
    none_patterns: tuple[str, ...]
    flags: int = 0

    def compile(self) -> _CompiledSignal:
        try:
            return _CompiledSignal(
                rule=self,
                any_re=tuple(re.compile(p, self.flags) for p in self.any_patterns),
                all_re=tuple(re.compile(p, self.flags) for p in self.all_patterns),
                none_re=tuple(re.compile(p, self.flags) for p in self.none_patterns),
            )
        except re.error as exc:
            raise RuleError(f"signal {self.id}: bad regex: {exc}") from exc


@dataclass(frozen=True)
class _CompiledSignal:
    rule: SignalRule
    any_re: tuple[re.Pattern[str], ...]
    all_re: tuple[re.Pattern[str], ...]
    none_re: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class CheckRule:
    id: str
    title: str
    description: str
    limitations: str
    signals: tuple[SignalRule, ...]

    def compile(self) -> _CompiledCheck:
        return _CompiledCheck(rule=self, signals=tuple(s.compile() for s in self.signals))


@dataclass(frozen=True)
class _CompiledCheck:
    rule: CheckRule
    signals: tuple[_CompiledSignal, ...]


@dataclass(frozen=True)
class RuleSet:
    schema_version: int
    checks: tuple[CheckRule, ...]

    def compile(self) -> _CompiledRuleSet:
        return _CompiledRuleSet(checks=tuple(c.compile() for c in self.checks))


@dataclass(frozen=True)
class _CompiledRuleSet:
    checks: tuple[_CompiledCheck, ...]

    def check(self, check_id: str) -> _CompiledCheck:
        for check in self.checks:
            if check.rule.id == check_id:
                return check
        raise KeyError(check_id)


@dataclass(frozen=True)
class IndexItem:
    source: str
    location: str
    text: str


@dataclass
class SignalHit:
    signal_id: str
    title: str
    strength: str
    description: str
    matched_patterns: list[str] = field(default_factory=list)
    items: list[IndexItem] = field(default_factory=list)


@dataclass
class Evidence:
    origin: str
    check: str
    signal: str
    source: str
    location: str
    text: str

    def as_dict(self) -> dict[str, str]:
        return {
            "origin": self.origin,
            "check": self.check,
            "signal": self.signal,
            "source": self.source,
            "location": self.location,
            "text": self.text,
        }


@dataclass
class Coverage:
    dex_files: int = 0
    classes: int = 0
    methods: int = 0
    fields: int = 0
    native_libs: int = 0
    resource_xml: int = 0
    manifest: bool = False
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        return {
            "dex_files": self.dex_files,
            "classes": self.classes,
            "methods": self.methods,
            "fields": self.fields,
            "native_libs": self.native_libs,
            "resource_xml": self.resource_xml,
            "manifest": self.manifest,
            "errors": list(self.errors),
        }


@dataclass
class StaticResult:
    check_id: str
    status: str
    confidence: str
    hits: list[SignalHit]
    evidence: list[Evidence]
    coverage: Coverage

    def as_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "confidence": self.confidence,
            "signals": [
                {
                    "id": h.signal_id,
                    "title": h.title,
                    "strength": h.strength,
                    "matched_patterns": list(h.matched_patterns),
                    "evidence": [i.text for i in h.items[:3]],
                }
                for h in self.hits
            ],
        }


def load_rules(path: str | Path | None = None) -> RuleSet:
    rules_path = Path(path) if path else _DEFAULT_RULES
    try:
        raw = json.loads(rules_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuleError(f"cannot load {rules_path}: {exc}") from exc
    if raw.get("schema_version") != 1:
        raise RuleError(f"{rules_path}: unsupported schema_version")
    checks = []
    for entry in raw.get("checks", []):
        signals = []
        for sig in entry.get("signals", []):
            match = sig.get("match", {})
            sources = match.get("source", [])
            if isinstance(sources, str):
                sources = [sources]
            signals.append(
                SignalRule(
                    id=_require(sig, "id", entry["id"]),
                    title=_require(sig, "title", entry["id"]),
                    strength=_require(sig, "strength", entry["id"]),
                    description=_require(sig, "description", entry["id"]),
                    sources=tuple(sources),
                    any_patterns=tuple(match.get("any", ())),
                    all_patterns=tuple(match.get("all", ())),
                    none_patterns=tuple(match.get("none", ())),
                    flags=re.IGNORECASE if sig.get("flags") == "i" else 0,
                )
            )
        checks.append(
            CheckRule(
                id=_require(entry, "id", "rule set"),
                title=_require(entry, "title", entry["id"]),
                description=_require(entry, "description", entry["id"]),
                limitations=_require(entry, "limitations", entry["id"]),
                signals=tuple(signals),
            )
        )
    return RuleSet(schema_version=1, checks=tuple(checks))


def coverage_for_apk(apk: ApkInfo) -> Coverage:
    return Coverage(
        dex_files=len(apk.dexes),
        classes=sum(len(dex.classes) for dex in apk.dexes),
        methods=sum(len(dex.methods) for dex in apk.dexes),
        fields=sum(len(dex.fields) for dex in apk.dexes),
        native_libs=len(apk.native_libs),
        resource_xml=len(apk.resource_xml),
        manifest=apk.manifest is not None,
        errors=list(apk.errors),
    )


def _require(entry: dict, key: str, owner: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value:
        raise RuleError(f"{owner}: missing string field {key!r}")
    return value


def build_index(apk: ApkInfo) -> dict[str, list[IndexItem]]:
    index: dict[str, list[IndexItem]] = {}

    def add(source: str, location: str, text: str) -> None:
        if not text:
            return
        index.setdefault(source, []).append(IndexItem(source, location, text))

    for dex in apk.dexes:
        for i, value in enumerate(dex.strings):
            add("dex_string", f"{dex.name}#strings[{i}]", value)
        for i, value in enumerate(dex.types):
            add("dex_type", f"{dex.name}#types[{i}]", value)
        for i, method in enumerate(dex.methods):
            add("dex_method", f"{dex.name}#methods[{i}]", method.ref)
        for i, fld in enumerate(dex.fields):
            add("dex_field", f"{dex.name}#fields[{i}]", fld.ref)
        for cls in dex.classes:
            add("dex_class", f"{dex.name}#class {cls.name}", cls.name)
            for iface in cls.interfaces:
                add("class_implements", f"{dex.name}#class {cls.name}", iface)

    if apk.manifest:
        for i, value in enumerate(apk.manifest.strings):
            add("manifest_string", f"AndroidManifest.xml#strings[{i}]", value)
    for name, strings in apk.resource_xml.items():
        for i, value in enumerate(strings):
            add("resource_string", f"{name}#strings[{i}]", value)
    for lib in apk.native_libs:
        for offset, value in lib.strings:
            add("native_string", f"{lib.path}+0x{offset:x}", value)
    for name in apk.zip_names:
        add("file_name", "APK entry", name)

    # The same literal often appears in several dex/ABI copies; keep the first
    # occurrence per source so evidence stays readable and matching stays fast.
    deduped: dict[str, list[IndexItem]] = {}
    for source, items in index.items():
        seen: set[str] = set()
        unique: list[IndexItem] = []
        for item in items:
            if item.text in seen:
                continue
            seen.add(item.text)
            unique.append(item)
        deduped[source] = unique
    return deduped


def evaluate_static(
    rules: RuleSet, index: dict[str, list[IndexItem]], coverage: Coverage
) -> list[StaticResult]:
    compiled = rules.compile()
    results = []
    for check in compiled.checks:
        hits: list[SignalHit] = []
        evidence: list[Evidence] = []
        for signal in check.signals:
            hit = _evaluate_signal(check.rule, signal, index)
            if hit is None:
                continue
            hits.append(hit)
            for item in hit.items[:_EVIDENCE_PER_SIGNAL]:
                evidence.append(
                    Evidence(
                        origin="static",
                        check=check.rule.id,
                        signal=hit.signal_id,
                        source=item.source,
                        location=item.location,
                        text=item.text,
                    )
                )
        status, confidence = _static_status(hits, coverage)
        results.append(
            StaticResult(
                check_id=check.rule.id,
                status=status,
                confidence=confidence,
                hits=sorted(hits, key=lambda h: (h.strength != "strong", h.signal_id)),
                evidence=evidence,
                coverage=coverage,
            )
        )
    return results


def _evaluate_signal(
    check: CheckRule, signal: _CompiledSignal, index: dict[str, list[IndexItem]]
) -> SignalHit | None:
    rule = signal.rule
    items = [item for source in rule.sources for item in index.get(source, [])]

    def search(regexes: tuple[re.Pattern[str], ...]) -> dict[str, list[IndexItem]]:
        found: dict[str, list[IndexItem]] = {}
        for regex in regexes:
            for item in items:
                if regex.search(item.text):
                    found.setdefault(regex.pattern, []).append(item)
        return found

    any_found = search(signal.any_re)
    all_found = search(signal.all_re)
    none_found = search(signal.none_re)

    if none_found:
        return None
    if signal.any_re and not any_found:
        return None
    if signal.all_re and len(all_found) != len(signal.all_re):
        return None

    matched: list[IndexItem] = []
    seen: set[str] = set()
    for mapping in (all_found, any_found):
        for pattern_items in mapping.values():
            for item in pattern_items:
                if item.text not in seen:
                    seen.add(item.text)
                    matched.append(item)

    if not matched:
        return None
    return SignalHit(
        signal_id=rule.id,
        title=rule.title,
        strength=rule.strength,
        description=rule.description,
        matched_patterns=sorted(set(all_found) | set(any_found)),
        items=matched,
    )


def _static_status(hits: list[SignalHit], coverage: Coverage) -> tuple[str, str]:
    strong = [h for h in hits if h.strength == "strong"]
    weak = [h for h in hits if h.strength != "strong"]
    if strong:
        return FOUND, "high"
    if len(weak) >= 2:
        return FOUND, "medium"
    if len(weak) == 1:
        return INCONCLUSIVE, "low"
    if coverage.errors and coverage.dex_files == 0:
        return INCONCLUSIVE, "low"
    return NOT_FOUND, "high" if not coverage.errors else "medium"
