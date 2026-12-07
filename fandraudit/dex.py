"""A deliberately small DEX reader.

The audit only needs string, type, field, method and class metadata.  Keeping
the parser in-tree (instead of pulling in a full decompiler) means the static
checks run on any machine with a stock Python, including GitHub Actions, and
that every piece of evidence can point at an exact table index.

This is not a general-purpose DEX implementation: it does not decode bytecode,
annotations, or debug info.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from dataclasses import dataclass, field

_MAGIC_PREFIX = b"dex\n"
_NO_INDEX = 0xFFFFFFFF


class DexError(ValueError):
    """Raised when a file is not a DEX we can read."""


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if off >= len(data):
            raise DexError("truncated uleb128")
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7
        if shift > 35:
            raise DexError("uleb128 too long")


def _decode_mutf8(raw: bytes) -> str:
    # MUTF-8 encodes NUL as C0 80; everything else is close enough to UTF-8
    # for the ASCII identifiers and paths we look for.
    raw = raw.replace(b"\xc0\x80", b"\x00")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


def _read_string(data: bytes, off: int) -> str:
    _, off = _uleb128(data, off)
    end = data.find(b"\x00", off)
    if end < 0:
        raise DexError("unterminated string data")
    return _decode_mutf8(data[off:end])


@dataclass(frozen=True)
class MethodRef:
    class_name: str
    name: str
    return_type: str
    params: str

    @property
    def ref(self) -> str:
        return f"{self.class_name}->{self.name}"

    @property
    def signature(self) -> str:
        return f"{self.ref}({self.params}){self.return_type}"


@dataclass(frozen=True)
class FieldRef:
    class_name: str
    name: str
    type_name: str

    @property
    def ref(self) -> str:
        return f"{self.class_name}->{self.name}"


@dataclass
class ClassDef:
    name: str
    superclass: str | None
    interfaces: list[str] = field(default_factory=list)
    source_file: str | None = None
    methods: list[MethodRef] = field(default_factory=list)

    @property
    def java_name(self) -> str:
        return descriptor_to_java(self.name)


def descriptor_to_java(descriptor: str) -> str:
    """Turn ``Lsg/vantagepoint/a/a;`` into ``sg.vantagepoint.a.a``."""
    if descriptor.startswith("L") and descriptor.endswith(";"):
        return descriptor[1:-1].replace("/", ".")
    return descriptor


@dataclass
class DexFile:
    name: str
    strings: list[str]
    types: list[str]
    methods: list[MethodRef]
    fields: list[FieldRef]
    classes: list[ClassDef]

    @property
    def method_refs(self) -> list[str]:
        return [m.ref for m in self.methods]


def parse_dex(data: bytes, name: str = "classes.dex") -> DexFile:
    if len(data) < 0x70 or not data.startswith(_MAGIC_PREFIX):
        raise DexError(f"{name}: not a DEX file")
    if data[7] != 0:
        raise DexError(f"{name}: unsupported DEX version")
    if _u32(data, 40) != 0x12345678:
        raise DexError(f"{name}: unsupported endianness")
    file_size = _u32(data, 32)
    if file_size > len(data):
        raise DexError(f"{name}: truncated (header says {file_size} bytes)")

    string_ids_size = _u32(data, 56)
    string_ids_off = _u32(data, 60)
    type_ids_size = _u32(data, 64)
    type_ids_off = _u32(data, 68)
    proto_ids_size = _u32(data, 72)
    proto_ids_off = _u32(data, 76)
    field_ids_size = _u32(data, 80)
    field_ids_off = _u32(data, 84)
    method_ids_size = _u32(data, 88)
    method_ids_off = _u32(data, 92)
    class_defs_size = _u32(data, 96)
    class_defs_off = _u32(data, 100)

    def need(off: int, size: int, what: str) -> None:
        if off + size > len(data):
            raise DexError(f"{name}: {what} table out of bounds")

    need(string_ids_off, string_ids_size * 4, "string_ids")
    need(type_ids_off, type_ids_size * 4, "type_ids")
    need(proto_ids_off, proto_ids_size * 12, "proto_ids")
    need(field_ids_off, field_ids_size * 8, "field_ids")
    need(method_ids_off, method_ids_size * 8, "method_ids")
    need(class_defs_off, class_defs_size * 32, "class_defs")

    strings: list[str] = []
    for i in range(string_ids_size):
        off = _u32(data, string_ids_off + i * 4)
        if off >= len(data):
            raise DexError(f"{name}: string #{i} out of bounds")
        strings.append(_read_string(data, off))

    types = [strings[_u32(data, type_ids_off + i * 4)] for i in range(type_ids_size)]

    protos: list[tuple[str, str]] = []
    for i in range(proto_ids_size):
        base = proto_ids_off + i * 12
        return_type = types[_u32(data, base + 4)]
        params_off = _u32(data, base + 8)
        params = ""
        if params_off:
            count = _u32(data, params_off)
            if params_off + 4 + count * 2 > len(data):
                raise DexError(f"{name}: proto #{i} parameters out of bounds")
            params = "".join(types[_u16(data, params_off + 4 + j * 2)] for j in range(count))
        protos.append((return_type, params))

    fields: list[FieldRef] = []
    for i in range(field_ids_size):
        base = field_ids_off + i * 8
        class_name = types[_u16(data, base)]
        type_name = types[_u16(data, base + 2)]
        field_name = strings[_u32(data, base + 4)]
        fields.append(FieldRef(class_name, field_name, type_name))

    methods: list[MethodRef] = []
    for i in range(method_ids_size):
        base = method_ids_off + i * 8
        class_name = types[_u16(data, base)]
        proto_idx = _u16(data, base + 2)
        method_name = strings[_u32(data, base + 4)]
        return_type, params = protos[proto_idx]
        methods.append(MethodRef(class_name, method_name, return_type, params))

    def type_list(off: int) -> list[str]:
        if not off:
            return []
        count = _u32(data, off)
        if off + 4 + count * 2 > len(data):
            raise DexError(f"{name}: type list out of bounds")
        return [types[_u16(data, off + 4 + j * 2)] for j in range(count)]

    classes: list[ClassDef] = []
    for i in range(class_defs_size):
        base = class_defs_off + i * 32
        class_idx = _u32(data, base)
        super_idx = _u32(data, base + 8)
        interfaces_off = _u32(data, base + 12)
        source_idx = _u32(data, base + 16)
        class_data_off = _u32(data, base + 24)
        cls = ClassDef(
            name=types[class_idx],
            superclass=None if super_idx == _NO_INDEX else types[super_idx],
            interfaces=type_list(interfaces_off),
            source_file=None if source_idx == _NO_INDEX else strings[source_idx],
        )
        if class_data_off:
            cls.methods = _read_class_methods(data, class_data_off, methods, name)
        classes.append(cls)

    return DexFile(
        name=name,
        strings=strings,
        types=types,
        methods=methods,
        fields=fields,
        classes=classes,
    )


def _read_class_methods(
    data: bytes, off: int, methods: list[MethodRef], name: str
) -> list[MethodRef]:
    static_fields, off = _uleb128(data, off)
    instance_fields, off = _uleb128(data, off)
    direct_methods, off = _uleb128(data, off)
    virtual_methods, off = _uleb128(data, off)

    for _ in range(static_fields + instance_fields):
        _, off = _uleb128(data, off)
        _, off = _uleb128(data, off)

    out: list[MethodRef] = []
    for count in (direct_methods, virtual_methods):
        # Each list carries its own diff chain, starting from zero.
        method_idx = 0
        for _ in range(count):
            diff, off = _uleb128(data, off)
            _, off = _uleb128(data, off)
            _, off = _uleb128(data, off)
            method_idx += diff
            if method_idx >= len(methods):
                raise DexError(f"{name}: class method index out of bounds")
            out.append(methods[method_idx])
    return out


def iter_strings(dexes: Iterable[DexFile]):
    for dex in dexes:
        for idx, value in enumerate(dex.strings):
            yield dex.name, idx, value
