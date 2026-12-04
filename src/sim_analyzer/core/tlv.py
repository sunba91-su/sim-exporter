from __future__ import annotations

from dataclasses import dataclass, field

from sim_analyzer.exceptions import MalformedDataError


@dataclass(slots=True)
class Tlv:
    tag: int
    tag_bytes: bytes
    length: int
    value: bytes
    raw: bytes
    children: list[Tlv] = field(default_factory=list)
    truncated: bool = False
    warning: str | None = None

    @property
    def tag_hex(self) -> str:
        return self.tag_bytes.hex().upper()

    @property
    def value_hex(self) -> str:
        return self.value.hex().upper()

    def as_int(self) -> int:
        return int.from_bytes(self.value, "big") if self.value else 0

    def to_dict(self) -> dict[str, object]:
        return {
            "tag": self.tag_hex,
            "length": self.length,
            "value": self.value_hex,
            "truncated": self.truncated,
            "children": [child.to_dict() for child in self.children],
        }


def _read_tag(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise MalformedDataError("Missing BER-TLV tag")
    start = offset
    first = data[offset]
    offset += 1
    if (first & 0x1F) == 0x1F:
        while True:
            if offset >= len(data):
                raise MalformedDataError("Truncated multi-byte BER-TLV tag")
            byte = data[offset]
            offset += 1
            if not byte & 0x80:
                break
    tag_bytes = data[start:offset]
    return int.from_bytes(tag_bytes, "big"), tag_bytes, offset


def _read_length(data: bytes, offset: int, *, strict: bool) -> tuple[int | None, int, bool, str | None]:
    if offset >= len(data):
        raise MalformedDataError("Missing BER-TLV length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset, False, None
    if first == 0x80:
        if strict:
            raise MalformedDataError("Indefinite BER-TLV lengths are not supported")
        return None, offset, True, "Indefinite BER-TLV length cannot be decoded"
    count = first & 0x7F
    if count > 4:
        raise MalformedDataError(f"BER-TLV length uses {count} bytes; maximum supported is 4")
    if offset + count > len(data):
        raise MalformedDataError("Truncated BER-TLV length")
    length = int.from_bytes(data[offset : offset + count], "big")
    return length, offset + count, False, None


def parse_tlv(data: bytes | bytearray, *, strict: bool = False, _depth: int = 0) -> list[Tlv]:
    """Parse BER-TLV records, preserving unknown tags and truncation details."""

    raw_data = bytes(data)
    tlvs: list[Tlv] = []
    offset = 0
    if _depth > 16:
        raise MalformedDataError("BER-TLV nesting exceeds 16 levels")
    while offset < len(raw_data):
        start = offset
        try:
            tag, tag_bytes, offset = _read_tag(raw_data, offset)
        except MalformedDataError as exc:
            if strict:
                raise
            remainder = raw_data[start:]
            tlvs.append(
                Tlv(
                    tag=0xFF,
                    tag_bytes=remainder[:1],
                    length=len(remainder),
                    value=remainder,
                    raw=remainder,
                    truncated=True,
                    warning=str(exc),
                )
            )
            break
        try:
            length, offset, indefinite, length_warning = _read_length(
                raw_data, offset, strict=strict
            )
        except MalformedDataError as exc:
            if strict:
                raise
            remainder = raw_data[start:]
            tlvs.append(
                Tlv(
                    tag=tag,
                    tag_bytes=tag_bytes,
                    length=len(remainder),
                    value=remainder,
                    raw=remainder,
                    truncated=True,
                    warning=str(exc),
                )
            )
            break
        if indefinite:
            value = raw_data[offset:]
            offset = len(raw_data)
            tlvs.append(
                Tlv(
                    tag=tag,
                    tag_bytes=tag_bytes,
                    length=len(value),
                    value=value,
                    raw=raw_data[start:],
                    truncated=True,
                    warning=length_warning,
                )
            )
            break
        assert length is not None
        remaining = len(raw_data) - offset
        truncated = length > remaining
        warning = None
        if truncated:
            warning = f"Declared length {length} exceeds remaining {remaining} bytes"
            if strict:
                raise MalformedDataError(
                    f"BER-TLV tag {tag_bytes.hex().upper()} is truncated: {warning}"
                )
            value = raw_data[offset:]
            offset = len(raw_data)
        else:
            value = raw_data[offset : offset + length]
            offset += length
        tlvs.append(
            Tlv(
                tag=tag,
                tag_bytes=tag_bytes,
                length=length,
                value=value,
                raw=raw_data[start:offset],
                truncated=truncated,
                warning=warning,
            )
        )
    return tlvs


def find_tlv(tlvs: list[Tlv], tag: int, *, recursive: bool = True) -> Tlv | None:
    for tlv in tlvs:
        if tlv.tag == tag:
            return tlv
        if recursive:
            if not tlv.children and tlv.value and tlv.tag & 0x20:
                try:
                    tlv.children = parse_tlv(tlv.value, strict=False)
                except MalformedDataError:
                    tlv.children = []
            if tlv.children:
                nested = find_tlv(tlv.children, tag, recursive=True)
                if nested is not None:
                    return nested
    return None


def parse_nested(tlv: Tlv, *, strict: bool = False) -> list[Tlv]:
    if not tlv.children:
        tlv.children = parse_tlv(tlv.value, strict=strict)
    return tlv.children
