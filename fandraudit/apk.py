"""APK inventory: DEX metadata, manifest, resource XML and native strings."""

from __future__ import annotations

import hashlib
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .axml import AxmlDocument, AxmlError, parse_axml
from .dex import ClassDef, DexError, DexFile, parse_dex

_ASCII_STRING = re.compile(rb"[\x20-\x7e]{4,}")
_MAX_NATIVE_BYTES = 16 * 1024 * 1024
_MAX_STRINGS_PER_BINARY = 20000

# Native strings can be very long (a bundled regex engine in a support
# library); keep evidence readable.
_MAX_STRING_LEN = 200


@dataclass
class NativeLib:
    path: str
    size: int
    strings: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class ApkInfo:
    path: Path
    sha256: str
    size: int
    package: str | None = None
    version_name: str | None = None
    version_code: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    debuggable: bool | None = None
    uses_cleartext_traffic: bool | None = None
    network_security_config_attr: bool = False
    permissions: list[str] = field(default_factory=list)
    activities: list[str] = field(default_factory=list)
    main_activity: str | None = None
    manifest: AxmlDocument | None = None
    dexes: list[DexFile] = field(default_factory=list)
    native_libs: list[NativeLib] = field(default_factory=list)
    resource_xml: dict[str, list[str]] = field(default_factory=dict)
    zip_names: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def nsc_candidates(self) -> list[str]:
        hits = []
        for name in self.zip_names:
            base = name.rsplit("/", 1)[-1].lower()
            if not name.startswith("res/xml/"):
                continue
            strings = self.resource_xml.get(name, [])
            if "network_security_config" in base or any(
                s in {"pin-set", "trust-anchors", "domain-config", "base-config"} for s in strings
            ):
                hits.append(name)
        return hits

    @property
    def all_class_defs(self) -> list[ClassDef]:
        return [cls for dex in self.dexes for cls in dex.classes]


def _resolve_activity(package: str, name: str) -> str:
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def load_apk(path: str | Path) -> ApkInfo:
    path = Path(path)
    raw = path.read_bytes()
    info = ApkInfo(
        path=path,
        sha256=hashlib.sha256(raw).hexdigest(),
        size=len(raw),
    )
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        info.errors.append(f"not a zip/apk: {exc}")
        return info

    with zf:
        info.zip_names = zf.namelist()

        manifest_name = "AndroidManifest.xml"
        if manifest_name in info.zip_names:
            try:
                info.manifest = parse_axml(zf.read(manifest_name))
            except (AxmlError, KeyError, IndexError, ValueError) as exc:
                info.errors.append(f"manifest parse failed: {exc}")

        if info.manifest and info.manifest.root is not None:
            _read_manifest(info)

        for name in sorted(n for n in info.zip_names if re.fullmatch(r"classes\d*\.dex", n)):
            try:
                info.dexes.append(parse_dex(zf.read(name), name))
            except (DexError, KeyError, IndexError, ValueError) as exc:
                info.errors.append(f"{name} parse failed: {exc}")

        for name in sorted(
            n for n in info.zip_names if n.startswith("res/xml/") and n.endswith(".xml")
        ):
            try:
                doc = parse_axml(zf.read(name))
                info.resource_xml[name] = doc.strings
            except (AxmlError, KeyError, IndexError, ValueError) as exc:
                info.errors.append(f"{name} parse failed: {exc}")

        for name in sorted(n for n in info.zip_names if n.startswith("lib/") and n.endswith(".so")):
            try:
                data = zf.read(name)[:_MAX_NATIVE_BYTES]
            except KeyError:
                continue
            lib = NativeLib(path=name, size=len(data))
            for match in _ASCII_STRING.finditer(data):
                text = match.group().decode("ascii", "replace")
                if len(text) > _MAX_STRING_LEN:
                    text = text[:_MAX_STRING_LEN]
                lib.strings.append((match.start(), text))
                if len(lib.strings) >= _MAX_STRINGS_PER_BINARY:
                    break
            info.native_libs.append(lib)

    return info


def _read_manifest(info: ApkInfo) -> None:
    root = info.manifest.root
    assert root is not None
    attrs = root.attributes
    info.package = _as_str(attrs.get("package"))
    info.version_name = _as_str(attrs.get("versionName"))
    version_code = attrs.get("versionCode")
    info.version_code = version_code if isinstance(version_code, int) else None

    uses_sdk = root.find("uses-sdk")
    if uses_sdk:
        info.min_sdk = _as_int(uses_sdk.attributes.get("minSdkVersion"))
        info.target_sdk = _as_int(uses_sdk.attributes.get("targetSdkVersion"))

    app = root.find("application")
    if app:
        debug = app.attributes.get("debuggable")
        info.debuggable = debug if isinstance(debug, bool) else None
        cleartext = app.attributes.get("usesCleartextTraffic")
        info.uses_cleartext_traffic = cleartext if isinstance(cleartext, bool) else None
        info.network_security_config_attr = "networkSecurityConfig" in app.attributes

    for perm in root.find_all("uses-permission"):
        name = _as_str(perm.attributes.get("name"))
        if name:
            info.permissions.append(name)

    for activity in root.find_all("activity"):
        name = _as_str(activity.attributes.get("name"))
        if not name or not info.package:
            continue
        full = _resolve_activity(info.package, name)
        info.activities.append(full)
        for action in activity.find_all("action"):
            if _as_str(action.attributes.get("name")) == "android.intent.action.MAIN":
                info.main_activity = full


def _as_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _as_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None
