from __future__ import annotations

import json
from typing import Any

from sim_analyzer.decoders.plmn import encode_plmn as encode_plmn_bytes
from sim_analyzer.filesystem.models import FileDefinition


def _plmn_parts(value: str | dict[str, object]) -> tuple[str, str]:
    if isinstance(value, str):
        mcc, mnc = value.replace("_", "-").split("-", 1)
        return mcc, mnc
    mcc = str(value.get("mcc", ""))
    mnc = str(value.get("mnc", ""))
    if not mcc or not mnc:
        plmn = str(value.get("plmn", ""))
        return _plmn_parts(plmn)
    return mcc, mnc


def _plmn_bytes(value: str | dict[str, object]) -> bytes:
    mcc, mnc = _plmn_parts(value)
    return encode_plmn_bytes(mcc, mnc)


def encode_spn(
    text: str | dict[str, Any],
    show_in_hplmn: bool = True,
    hide_in_oplmn: bool = False,
) -> bytes:
    if isinstance(text, dict):
        data = text
        text = str(data.get("text", ""))
        show_in_hplmn = bool(data.get("show_in_hplmn", show_in_hplmn))
        hide_in_oplmn = bool(data.get("hide_in_oplmn", hide_in_oplmn))
    encoded = str(text).encode("ascii", errors="replace")[:16]
    flags = (0x01 if show_in_hplmn else 0) | (0x02 if hide_in_oplmn else 0)
    return bytes([flags]) + encoded.ljust(16, b"\xff")


def encode_service_table(numbers: list[int] | dict[str, Any], length: int = 8) -> bytes:
    if isinstance(numbers, dict):
        numbers = [int(value) for value in numbers.get("enabled", [])]
    data = bytearray(length)
    for number in numbers:
        if not 1 <= int(number) <= length * 8:
            raise ValueError(f"Service number {number} is outside 1..{length * 8}")
        index = int(number) - 1
        data[index // 8] |= 1 << (index % 8)
    return bytes(data)


def _act_mask(names: list[str] | None) -> int:
    if not names:
        return 0xFFFF
    mask = 0
    for name in names:
        upper = name.upper()
        if upper == "UTRAN":
            mask |= 1 << 15
        elif upper == "NG-RAN":
            mask |= 1 << 11
        elif "E-UTRAN WB-S1" in upper:
            mask |= 0x6000
        elif "E-UTRAN NB-S1" in upper:
            mask |= 0x4000
        elif "GSM COMPACT" in upper:
            mask |= 0x0040
        elif "CDMA2000 HRPD" in upper:
            mask |= 0x0020
        elif "CDMA2000 1XRTT" in upper:
            mask |= 0x0010
        elif "EC-GSM" in upper:
            mask |= 0x0086
        elif upper == "GSM":
            mask |= 0x0080
    return mask or 0xFFFF


def encode_plmn_act(entries: list[dict[str, Any]]) -> list[bytes]:
    records: list[bytes] = []
    for entry in entries:
        act = entry.get("access_technologies", [])
        records.append(_plmn_bytes(entry) + _act_mask(act).to_bytes(2, "big"))
    return records


def encode_ehplmn(plmns: list[str | dict[str, object]]) -> bytes:
    return b"".join(_plmn_bytes(item) for item in plmns)


def encode_plmn_list(plmns: list[str | dict[str, object]]) -> bytes:
    return encode_ehplmn(plmns)


def encode_spdi(plmns: list[str | dict[str, object]]) -> bytes:
    payload = b"".join(_plmn_bytes(item) for item in plmns)
    inner = b"\x80" + bytes([len(payload)]) + payload
    return b"\xA3" + bytes([len(inner)]) + inner


def _network_name(text: str) -> bytes:
    encoded = b"\x90" + text.encode("utf-16-be")
    return b"\x43" + bytes([len(encoded)]) + encoded


def encode_pnn(names: list[str | None], record_length: int = 48) -> list[bytes]:
    records: list[bytes] = []
    for name in names:
        if name is None:
            records.append(b"\xff" * record_length)
            continue
        record = _network_name(str(name))
        if len(record) > record_length:
            raise ValueError(f"PNN record needs {len(record)} bytes, limit is {record_length}")
        records.append(record.ljust(record_length, b"\xff"))
    return records


def encode_opl(entries: list[dict[str, Any]]) -> list[bytes]:
    records: list[bytes] = []
    for entry in entries:
        lac_min = bytes.fromhex(str(entry.get("lac_min", "0000")))
        lac_max = bytes.fromhex(str(entry.get("lac_max", "FFFE")))
        if len(lac_min) != 2 or len(lac_max) != 2:
            raise ValueError("LAC min/max must be two-byte hex values")
        pnn = int(entry.get("pnn_record", 0))
        if not 0 <= pnn <= 0xFF:
            raise ValueError("PNN record must be 0..255")
        records.append(_plmn_bytes(entry) + lac_min + lac_max + bytes([pnn]))
    return records


def encode_language(values: list[str]) -> bytes:
    raw = "".join(str(value)[:2].ljust(2) for value in values).encode("ascii", errors="replace")
    return raw


def encode_domain(value: str) -> bytes:
    payload = value.encode("utf-8")
    if len(payload) > 0xFF:
        raise ValueError("Domain is too long")
    return b"\x80" + bytes([len(payload)]) + payload


def encode_decoded(definition: FileDefinition, payload: Any) -> bytes | list[bytes]:
    decoder = definition.decoder or ""
    if decoder == "spn":
        if isinstance(payload, str):
            return encode_spn(payload)
        return encode_spn(payload or {})
    if decoder == "pnn":
        if isinstance(payload, dict):
            payload = payload.get("records", [])
        return encode_pnn(list(payload), definition.record_length or 48)
    if decoder == "opl":
        return encode_opl(list(payload))
    if decoder == "spdi":
        return encode_spdi(list(payload))
    if decoder == "plmn_act":
        return encode_plmn_act(list(payload))
    if decoder == "plmn":
        return encode_plmn_list(list(payload))
    if decoder in {"ust", "est", "ist"}:
        return encode_service_table(payload, definition.size or 8)
    if decoder == "language":
        if isinstance(payload, str):
            payload = [payload[index : index + 2] for index in range(0, len(payload), 2)]
        return encode_language(list(payload))
    if decoder == "domain":
        return encode_domain(str(payload))
    if isinstance(payload, dict) and "raw_hex" in payload:
        return bytes.fromhex(str(payload["raw_hex"]).replace(" ", ""))
    if isinstance(payload, str):
        return bytes.fromhex(payload.replace(" ", ""))
    raise ValueError(f"No decoded encoder for {definition.name}")


def payload_for_editor(definition: FileDefinition, decoded: Any) -> Any:
    """Return a JSON-friendly editor payload for a decoded file value."""

    if decoded is None:
        return {"raw_hex": ""}
    if definition.decoder in {"spn", "domain"}:
        return decoded
    if definition.decoder in {"pnn", "opl", "spdi", "plmn_act", "plmn"} and isinstance(
        decoded, list
    ):
        return [
            item.model_dump() if hasattr(item, "model_dump") else item
            for item in decoded
        ]
    if definition.decoder in {"ust", "est", "ist"}:
        return {
            "enabled": [
                entry.number
                for entry in getattr(decoded, "entries", [])
                if entry.available or entry.enabled
            ]
        }
    if definition.decoder == "language":
        return decoded
    return {"raw_hex": decoded if isinstance(decoded, str) else json.dumps(decoded)}
