"""Minimal Android binary XML (AXML) reader.

Only what a manifest / network-security-config review needs: element names,
attributes and their typed values.  Android strips element and attribute
names out of the compiled XML into a string pool, so a plain ``grep`` on
``AndroidManifest.xml`` cannot see ``networkSecurityConfig``; this parser can.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104

_UTF8_FLAG = 1 << 8
_NO_INDEX = 0xFFFFFFFF


class AxmlError(ValueError):
    pass


@dataclass
class Element:
    name: str
    attributes: dict[str, object] = field(default_factory=dict)
    children: list[Element] = field(default_factory=list)
    text: str = ""

    def find_all(self, name: str):
        for child in self.children:
            if child.name == name:
                yield child
            yield from child.find_all(name)

    def find(self, name: str) -> Element | None:
        return next(self.find_all(name), None)


@dataclass
class AxmlDocument:
    strings: list[str]
    root: Element | None


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _decode_length8(data: bytes, off: int) -> tuple[int, int]:
    first = data[off]
    if first & 0x80:
        return ((first & 0x7F) << 8) | data[off + 1], off + 2
    return first, off + 1


def _decode_length16(data: bytes, off: int) -> tuple[int, int]:
    first = _u16(data, off)
    if first & 0x8000:
        return ((first & 0x7FFF) << 16) | _u16(data, off + 2), off + 4
    return first, off + 2


def _parse_string_pool(data: bytes, off: int) -> list[str]:
    header_size = _u16(data, off + 2)
    size = _u32(data, off + 4)
    count = _u32(data, off + 8)
    flags = _u32(data, off + 16)
    strings_start = _u32(data, off + 20)
    if off + size > len(data):
        raise AxmlError("string pool out of bounds")
    utf8 = bool(flags & _UTF8_FLAG)
    out: list[str] = []
    for i in range(count):
        start = off + strings_start + _u32(data, off + header_size + i * 4)
        if utf8:
            _, pos = _decode_length8(data, start)  # character count
            byte_len, pos = _decode_length8(data, pos)
            raw = data[pos : pos + byte_len]
            out.append(raw.decode("utf-8", "replace"))
        else:
            char_len, pos = _decode_length16(data, start)
            raw = data[pos : pos + char_len * 2]
            out.append(raw.decode("utf-16-le", "replace"))
    return out


def _string(strings: list[str], index: int) -> str:
    if index == _NO_INDEX or index >= len(strings):
        return ""
    return strings[index]


def parse_axml(data: bytes) -> AxmlDocument:
    if len(data) < 8 or _u16(data, 0) != RES_XML_TYPE:
        raise AxmlError("not an AXML document")
    strings: list[str] = []
    root: Element | None = None
    stack: list[Element] = []
    off = _u16(data, 2)
    end = min(len(data), _u32(data, 4))
    while off + 8 <= end:
        chunk_type = _u16(data, off)
        chunk_size = _u32(data, off + 4)
        if chunk_size < 8 or off + chunk_size > end:
            break
        if chunk_type == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, off)
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            node_header = 16
            ext = off + node_header
            if ext + 20 > off + chunk_size:
                raise AxmlError("truncated start element")
            name = _string(strings, _u32(data, ext + 4))
            attr_start = _u16(data, ext + 8)
            attr_size = _u16(data, ext + 10)
            attr_count = _u16(data, ext + 12)
            attrs: dict[str, object] = {}
            base = ext + attr_start
            for i in range(attr_count):
                pos = base + i * attr_size
                if pos + 20 > off + chunk_size:
                    raise AxmlError("truncated attribute")
                attr_name = _string(strings, _u32(data, pos + 4))
                raw_value = _u32(data, pos + 8)
                data_type = data[pos + 15]
                value_data = _u32(data, pos + 16)
                if raw_value != _NO_INDEX:
                    value: object = _string(strings, raw_value)
                elif data_type == 0x03:  # string
                    value = _string(strings, value_data)
                elif data_type == 0x12:  # boolean
                    value = bool(value_data)
                elif data_type in (0x10, 0x11):  # int dec / hex
                    value = value_data
                elif data_type == 0x01:  # reference
                    value = f"@0x{value_data:08x}"
                elif data_type == 0x00:
                    value = None
                else:
                    value = value_data
                if attr_name:
                    attrs[attr_name] = value
            element = Element(name=name, attributes=attrs)
            if stack:
                stack[-1].children.append(element)
            else:
                root = element
            stack.append(element)
        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            if stack:
                stack.pop()
        elif chunk_type == RES_XML_CDATA_TYPE:
            ext = off + 16
            if stack and ext + 4 <= off + chunk_size:
                text = _string(strings, _u32(data, ext))
                stack[-1].text += text
        off += chunk_size
    return AxmlDocument(strings=strings, root=root)


def axml_strings(data: bytes) -> list[str]:
    """Return the string pool even when the document is only partly readable."""
    try:
        return parse_axml(data).strings
    except (AxmlError, struct.error, IndexError):
        return []
