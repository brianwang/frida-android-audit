"""Tiny DEX writer used by the self-test and the test suite.

It emits just enough of the format for :mod:`fandraudit.dex` (string, type,
proto, field, method and class tables plus class_data).  It deliberately
contains no bytecode: the self-test exercises the *detector*, not Android.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

_NO_INDEX = 0xFFFFFFFF
_HEADER_SIZE = 0x70


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _align4(data: bytearray) -> None:
    while len(data) % 4:
        data.append(0)


def _shorty(return_type: str, params: tuple[str, ...]) -> str:
    def one(descriptor: str) -> str:
        return "L" if descriptor.startswith(("L", "[")) else descriptor[0]

    return one(return_type) + "".join(one(param) for param in params)


@dataclass
class _Class:
    name: str
    superclass: str = "Ljava/lang/Object;"
    interfaces: list[str] = field(default_factory=list)
    methods: list[tuple[str, str, str, tuple[str, ...]]] = field(default_factory=list)


class DexBuilder:
    def __init__(self) -> None:
        self._strings: set[str] = set()
        self._types: set[str] = set()
        self._protos: set[tuple[str, tuple[str, ...]]] = set()
        self._fields: set[tuple[str, str, str]] = set()
        self._methods: set[tuple[str, str, str, tuple[str, ...]]] = set()
        self._classes: dict[str, _Class] = {}

    def string(self, value: str) -> None:
        self._strings.add(value)

    def type(self, descriptor: str) -> None:
        self._types.add(descriptor)

    def proto(self, return_type: str, params: tuple[str, ...] = ()) -> None:
        self._types.add(return_type)
        for param in params:
            self._types.add(param)
        self._protos.add((return_type, params))

    def field(self, class_name: str, name: str, type_name: str) -> None:
        self._types.update((class_name, type_name))
        self.strings_(name)
        self._fields.add((class_name, type_name, name))

    def method(
        self,
        class_name: str,
        name: str,
        return_type: str = "V",
        params: tuple[str, ...] = (),
    ) -> tuple[str, str, str, tuple[str, ...]]:
        ref = (class_name, name, return_type, params)
        self._types.add(class_name)
        self.strings_(name)
        self.proto(return_type, params)
        self._methods.add(ref)
        return ref

    def strings_(self, value: str) -> None:
        self._strings.add(value)

    def clazz(
        self,
        name: str,
        superclass: str = "Ljava/lang/Object;",
        interfaces: tuple[str, ...] = (),
        methods: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (),
    ) -> None:
        for descriptor in (name, superclass, *interfaces):
            self._types.add(descriptor)
        self._classes[name] = _Class(
            name=name,
            superclass=superclass,
            interfaces=list(interfaces),
            methods=list(methods),
        )

    def build(self) -> bytes:
        self._strings.update(self._types)
        for return_type, params in self._protos:
            self._strings.add(_shorty(return_type, params))
        strings = sorted(self._strings)
        string_idx = {value: i for i, value in enumerate(strings)}

        types = sorted(self._types, key=string_idx.__getitem__)
        type_idx = {value: i for i, value in enumerate(types)}

        protos = sorted(self._protos, key=lambda p: (type_idx[p[0]], p[1]))
        proto_idx = {proto: i for i, proto in enumerate(protos)}

        fields = sorted(
            self._fields,
            key=lambda f: (type_idx[f[0]], type_idx[f[1]], string_idx[f[2]]),
        )

        methods = sorted(
            self._methods,
            key=lambda m: (type_idx[m[0]], proto_idx[(m[2], m[3])], string_idx[m[1]]),
        )
        method_idx = {method: i for i, method in enumerate(methods)}

        class_defs = sorted(self._classes.values(), key=lambda c: type_idx[c.name])

        # Build class_data blobs and interface type lists first; their offsets
        # depend only on sizes, so we can lay everything out in one pass.
        class_data_blobs: list[bytes] = []
        for cls in class_defs:
            indices = sorted(method_idx[method] for method in cls.methods if method in method_idx)
            blob = bytearray()
            blob += _uleb128(0)  # static fields
            blob += _uleb128(0)  # instance fields
            blob += _uleb128(0)  # direct methods
            blob += _uleb128(len(indices))  # virtual methods
            previous = 0
            for index in indices:
                blob += _uleb128(index - previous)
                blob += _uleb128(0x0001)  # ACC_PUBLIC
                blob += _uleb128(0)  # no code item
                previous = index
            class_data_blobs.append(bytes(blob))

        interface_lists: list[bytes | None] = []
        for cls in class_defs:
            if not cls.interfaces:
                interface_lists.append(None)
                continue
            body = struct.pack("<I", len(cls.interfaces))
            body += b"".join(struct.pack("<H", type_idx[iface]) for iface in cls.interfaces)
            interface_lists.append(body)

        out = bytearray(_HEADER_SIZE)
        string_ids_off = len(out)
        out += b"\x00" * (4 * len(strings))
        type_ids_off = len(out)
        out += b"\x00" * (4 * len(types))
        proto_ids_off = len(out)
        out += b"\x00" * (12 * len(protos))
        field_ids_off = len(out)
        out += b"\x00" * (8 * len(fields))
        method_ids_off = len(out)
        out += b"\x00" * (8 * len(methods))
        class_defs_off = len(out)
        out += b"\x00" * (32 * len(class_defs))

        data_off = len(out)

        class_data_offsets: list[int] = []
        for blob in class_data_blobs:
            _align4(out)
            class_data_offsets.append(len(out))
            out += blob

        interface_offsets: list[int] = []
        for body in interface_lists:
            if body is None:
                interface_offsets.append(0)
                continue
            _align4(out)
            interface_offsets.append(len(out))
            out += body

        string_data_offsets: list[int] = []
        for value in strings:
            _align4(out)
            string_data_offsets.append(len(out))
            encoded = value.encode("utf-8")
            out += _uleb128(len(value))  # UTF-16 code units; fixture is ASCII
            out += encoded + b"\x00"

        data_size = len(out) - data_off

        for i, offset in enumerate(string_data_offsets):
            struct.pack_into("<I", out, string_ids_off + i * 4, offset)
        for i, descriptor in enumerate(types):
            struct.pack_into("<I", out, type_ids_off + i * 4, string_idx[descriptor])
        for i, (return_type, params) in enumerate(protos):
            base = proto_ids_off + i * 12
            struct.pack_into("<I", out, base, string_idx[_shorty(return_type, params)])
            struct.pack_into("<I", out, base + 4, type_idx[return_type])
            struct.pack_into("<I", out, base + 8, 0)  # no parameters
        for i, (class_name, type_name, name) in enumerate(fields):
            base = field_ids_off + i * 8
            struct.pack_into("<H", out, base, type_idx[class_name])
            struct.pack_into("<H", out, base + 2, type_idx[type_name])
            struct.pack_into("<I", out, base + 4, string_idx[name])
        for i, (class_name, name, return_type, params) in enumerate(methods):
            base = method_ids_off + i * 8
            struct.pack_into("<H", out, base, type_idx[class_name])
            struct.pack_into("<H", out, base + 2, proto_idx[(return_type, params)])
            struct.pack_into("<I", out, base + 4, string_idx[name])
        for i, cls in enumerate(class_defs):
            base = class_defs_off + i * 32
            has_super = cls.superclass in type_idx
            struct.pack_into("<I", out, base, type_idx[cls.name])
            struct.pack_into("<I", out, base + 4, 0x0001)
            struct.pack_into(
                "<I", out, base + 8, type_idx[cls.superclass] if has_super else _NO_INDEX
            )
            struct.pack_into("<I", out, base + 12, interface_offsets[i])
            struct.pack_into("<I", out, base + 16, _NO_INDEX)  # source_file_idx
            struct.pack_into("<I", out, base + 20, 0)  # annotations_off
            struct.pack_into("<I", out, base + 24, class_data_offsets[i])
            struct.pack_into("<I", out, base + 28, 0)  # static_values_off

        header = struct.pack(
            "<8sI20sIIIIIIIIIIIIIIIIIIII",
            b"dex\n035\x00",
            0,  # checksum
            b"\x00" * 20,  # signature
            len(out),
            _HEADER_SIZE,
            0x12345678,
            0,
            0,
            0,  # map_off
            len(strings),
            string_ids_off,
            len(types),
            type_ids_off,
            len(protos),
            proto_ids_off,
            len(fields),
            field_ids_off,
            len(methods),
            method_ids_off,
            len(class_defs),
            class_defs_off,
            data_size,
            data_off,
        )
        assert len(header) == _HEADER_SIZE, len(header)
        out[:_HEADER_SIZE] = header

        out[12:32] = hashlib.sha1(bytes(out[32:])).digest()
        struct.pack_into("<I", out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
        return bytes(out)


def build_fixture_dex(positive: bool) -> bytes:
    b = DexBuilder()
    b.string("Lcom/example/auditfixture/MainActivity;")
    b.string("Lcom/example/auditfixture/PinningTrustManager;")

    if not positive:
        b.method(
            "Lcom/example/auditfixture/MainActivity;",
            "hello",
            params=(),
        )
        b.string("hello world")
        b.clazz(
            "Lcom/example/auditfixture/MainActivity;",
            methods=(
                (
                    "Lcom/example/auditfixture/MainActivity;",
                    "hello",
                    "V",
                    (),
                ),
            ),
        )
        return b.build()

    # Root detection
    root_paths = [
        "/system/app/Superuser.apk",
        "/system/xbin/daemonsu",
        "/system/bin/.ext/.su",
        "/data/local/su",
    ]
    for path in root_paths:
        b.string(path)
    b.string("su")
    b.string("test-keys")
    b.field("Landroid/os/Build;", "TAGS", "Ljava/lang/String;")
    exec_ref = b.method("Ljava/lang/Runtime;", "exec", "Ljava/lang/Process;")

    # Anti-debug
    debug_ref = b.method("Landroid/os/Debug;", "isDebuggerConnected", "Z")
    stack_ref = b.method(
        "Ljava/lang/Throwable;",
        "getStackTrace",
        "[Ljava/lang/StackTraceElement;",
    )
    b.string("TracerPid")
    b.string("App is debuggable!")
    b.string("Debugger detected!")
    b.field("Landroid/content/pm/ApplicationInfo;", "flags", "I")

    # SSL pinning
    b.type("Lokhttp3/CertificatePinner;")
    b.string("sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    trust_ref = b.method(
        "Lcom/example/auditfixture/PinningTrustManager;",
        "checkServerTrusted",
        "V",
        ("[Ljava/security/cert/X509Certificate;", "Ljava/lang/String;"),
    )

    # Signature verification
    package_ref = b.method(
        "Landroid/content/pm/PackageManager;",
        "getPackageInfo",
        "Landroid/content/pm/PackageInfo;",
    )
    signature_ref = b.method(
        "Landroid/content/pm/Signature;",
        "toByteArray",
        "[B",
    )
    b.field(
        "Landroid/content/pm/PackageInfo;",
        "signatures",
        "[Landroid/content/pm/Signature;",
    )
    digest_ref = b.method(
        "Ljava/security/MessageDigest;",
        "digest",
        "[B",
    )

    main = "Lcom/example/auditfixture/MainActivity;"
    b.clazz(
        main,
        methods=(
            exec_ref,
            debug_ref,
            stack_ref,
            package_ref,
            signature_ref,
            digest_ref,
        ),
    )
    b.clazz(
        "Lcom/example/auditfixture/PinningTrustManager;",
        interfaces=("Ljavax/net/ssl/X509TrustManager;",),
        methods=(trust_ref,),
    )
    return b.build()
