from __future__ import annotations

from typing import Any

from sim_analyzer.core.tlv import Tlv, parse_tlv
from sim_analyzer.exceptions import MalformedDataError
from sim_analyzer.models import FcpInfo, FileStructure

LIFECYCLE = {
    0x00: "no_information",
    0x01: "creation",
    0x03: "initialisation",
    0x04: "operational_deactivated",
    0x05: "operational_activated",
    0x06: "termination",
    0xFF: "terminated_or_unknown (0xFF)",
}


def _top(tlvs: list[Tlv], tag: int) -> Tlv | None:
    for tlv in tlvs:
        if tlv.tag == tag:
            return tlv
    return None


def _structure_from_descriptor(value: bytes) -> tuple[FileStructure, int | None, int | None]:
    if not value:
        return FileStructure.UNKNOWN, None, None
    descriptor = value[0]
    if descriptor == 0x39:
        return FileStructure.BER_TLV, None, None
    file_type = (descriptor >> 3) & 0x07
    structure_bits = descriptor & 0x07
    if file_type == 0x07:
        structure = FileStructure.DF
    elif structure_bits == 0x01:
        structure = FileStructure.TRANSPARENT
    elif structure_bits == 0x02:
        structure = FileStructure.LINEAR_FIXED
    elif structure_bits == 0x06:
        structure = FileStructure.CYCLIC
    else:
        structure = FileStructure.UNKNOWN
    # TS 102 221 file descriptor: descriptor byte, 0x21 marker, record length
    # (two bytes), record count (one byte).
    record_length = int.from_bytes(value[2:4], "big") if len(value) >= 4 else None
    record_count = value[4] if len(value) >= 5 else None
    return structure, record_length, record_count


def _nested_dict(value: bytes) -> dict[str, Any]:
    try:
        children = parse_tlv(value, strict=False)
    except MalformedDataError:
        return {"raw": value.hex().upper()}
    return {
        child.tag_hex: {
            "length": child.length,
            "value": child.value_hex,
            "int": child.as_int() if child.length <= 8 else None,
        }
        for child in children
    }


def parse_fcp(data: bytes | bytearray | str) -> FcpInfo:
    """Parse an ETSI TS 102 221 FCP template (tag 62)."""

    if isinstance(data, str):
        try:
            raw = bytes.fromhex(data.replace(" ", ""))
        except ValueError as exc:
            raise MalformedDataError(f"Invalid FCP hex: {exc}") from exc
    else:
        raw = bytes(data)
    if not raw:
        raise MalformedDataError("FCP response is empty")
    try:
        outer = parse_tlv(raw, strict=True)
    except MalformedDataError:
        raise
    if len(outer) != 1 or outer[0].tag != 0x62:
        tag = outer[0].tag_hex if outer else "none"
        raise MalformedDataError(f"Expected FCP template tag 62, found {tag}")
    children = parse_tlv(outer[0].value, strict=True)
    outer[0].children = children

    info = FcpInfo(raw=raw.hex().upper(), raw_tlvs=[tlv.to_dict() for tlv in children])
    size_tlv = _top(children, 0x80)
    if size_tlv is not None:
        info.size = size_tlv.as_int()
    total_tlv = _top(children, 0x81)
    if total_tlv is not None:
        info.total_size = total_tlv.as_int()
    fid_tlv = _top(children, 0x83)
    if fid_tlv is not None:
        info.file_id = fid_tlv.value_hex
    sfi_tlv = _top(children, 0x88)
    if sfi_tlv is not None:
        info.short_file_id = sfi_tlv.as_int()

    descriptor_tlv = _top(children, 0x82)
    if descriptor_tlv is not None:
        info.file_descriptor = descriptor_tlv.value_hex
        structure, record_length, record_count = _structure_from_descriptor(descriptor_tlv.value)
        info.structure = structure
        info.record_length = record_length
        info.record_count = record_count

    lifecycle_tlv = _top(children, 0x8A)
    if lifecycle_tlv is not None:
        code = lifecycle_tlv.as_int()
        info.lifecycle = LIFECYCLE.get(code, f"unknown (0x{code:02X})")

    compact_tlv = _top(children, 0x8C)
    if compact_tlv is not None:
        info.security_attributes["compact"] = compact_tlv.value_hex
    referenced_tlv = _top(children, 0x8B)
    if referenced_tlv is not None:
        info.security_attributes["referenced"] = referenced_tlv.value_hex
    expanded_tlv = _top(children, 0xAB)
    if expanded_tlv is not None:
        info.security_attributes["expanded"] = expanded_tlv.value_hex

    proprietary_tlv = _top(children, 0xA5)
    if proprietary_tlv is not None:
        info.security_attributes["proprietary"] = proprietary_tlv.value_hex
        nested = _nested_dict(proprietary_tlv.value)
        uicc = nested.get("80")
        if isinstance(uicc, dict) and isinstance(uicc.get("value"), str):
            info.uicc_characteristics = uicc["value"]
        memory = nested.get("83")
        if isinstance(memory, dict) and isinstance(memory.get("int"), int):
            info.available_memory = memory["int"]

    pin_tlv = _top(children, 0xC6)
    if pin_tlv is not None:
        info.pin_status_template = _nested_dict(pin_tlv.value)

    return info
