"""Test helpers: a minimal AXML writer and fixture builders."""

from __future__ import annotations

import struct


def _string_pool(strings: list[str]) -> bytes:
    offsets: list[int] = []
    data = bytearray()
    for text in strings:
        offsets.append(len(data))
        encoded = text.encode("utf-8")
        data += bytes([len(text), len(encoded)]) + encoded + b"\x00"
    header_size = 28
    strings_start = header_size + 4 * len(strings)
    size = strings_start + len(data)
    out = struct.pack("<HHI", 0x0001, header_size, size)
    out += struct.pack("<IIIII", len(strings), 0, 0x100, strings_start, 0)
    out += b"".join(struct.pack("<I", offset) for offset in offsets)
    out += bytes(data)
    return out


class AxmlWriter:
    def __init__(self) -> None:
        self.strings: list[str] = []
        self.chunks: list[bytes] = []

    def str(self, value: str) -> int:
        if value not in self.strings:
            self.strings.append(value)
        return self.strings.index(value)

    def start(self, name: str, attrs: list[tuple[str, str, object]]) -> None:
        name_idx = self.str(name)
        body = bytearray()
        for attr_name, kind, value in attrs:
            if kind == "string":
                value_idx = self.str(str(value))
                body += struct.pack(
                    "<IIIHBBI",
                    _NO_INDEX,
                    self.str(attr_name),
                    value_idx,
                    8,
                    0,
                    0x03,
                    value_idx,
                )
            elif kind == "int":
                body += struct.pack(
                    "<IIIHBBI", _NO_INDEX, self.str(attr_name), _NO_INDEX, 8, 0, 0x10, int(value)
                )
            elif kind == "bool":
                body += struct.pack(
                    "<IIIHBBI",
                    _NO_INDEX,
                    self.str(attr_name),
                    _NO_INDEX,
                    8,
                    0,
                    0x12,
                    1 if value else 0,
                )
            elif kind == "ref":
                body += struct.pack(
                    "<IIIHBBI",
                    _NO_INDEX,
                    self.str(attr_name),
                    _NO_INDEX,
                    8,
                    0,
                    0x01,
                    int(value),
                )
            else:  # pragma: no cover - test authoring error
                raise ValueError(kind)
        ext = struct.pack("<IIHHHHHH", _NO_INDEX, name_idx, 20, 20, len(attrs), 0, 0, 0)
        size = 16 + len(ext) + len(body)
        self.chunks.append(
            struct.pack("<HHI", 0x0102, 16, size)
            + struct.pack("<II", 0, _NO_INDEX)
            + ext
            + bytes(body)
        )
        # String indices are assigned while walking; the pool is emitted last.

    def end(self, name: str) -> None:
        self.chunks.append(
            struct.pack("<HHI", 0x0103, 16, 24) + struct.pack("<II", _NO_INDEX, self.str(name))
        )

    def build(self) -> bytes:
        pool = _string_pool(self.strings)
        body = b"".join(self.chunks)
        total = 8 + len(pool) + len(body)
        return struct.pack("<HHI", 0x0003, 8, total) + pool + body


_NO_INDEX = 0xFFFFFFFF


def sample_manifest() -> bytes:
    writer = AxmlWriter()
    writer.start(
        "manifest",
        [
            ("package", "string", "com.example.auditfixture"),
            ("versionName", "string", "1.2.3"),
            ("versionCode", "int", 7),
        ],
    )
    writer.start(
        "uses-sdk",
        [("minSdkVersion", "int", 21), ("targetSdkVersion", "int", 33)],
    )
    writer.start(
        "application",
        [
            ("debuggable", "bool", True),
            ("usesCleartextTraffic", "bool", False),
        ],
    )
    writer.start("activity", [("name", "string", ".MainActivity")])
    writer.start("intent-filter", [])
    writer.start("action", [("name", "string", "android.intent.action.MAIN")])
    writer.end("action")
    writer.end("intent-filter")
    writer.end("activity")
    writer.end("application")
    writer.end("manifest")
    return writer.build()
