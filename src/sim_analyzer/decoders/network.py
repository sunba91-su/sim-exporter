from __future__ import annotations

from dataclasses import dataclass

from sim_analyzer.core.tlv import find_tlv, parse_tlv
from sim_analyzer.decoders.generic import (
    decode_gsm7_unpacked,
    decode_network_name,
    decode_ucs2,
)
from sim_analyzer.decoders.plmn import decode_plmn
from sim_analyzer.exceptions import MalformedDataError
from sim_analyzer.models import OplEntry, PlmnEntry


@dataclass(frozen=True, slots=True)
class SpnInfo:
    text: str
    show_in_hplmn: bool
    hide_in_oplmn: bool
    raw: str


def _to_bytes(data: bytes | bytearray | str) -> bytes:
    if isinstance(data, str):
        try:
            return bytes.fromhex(data.replace(" ", ""))
        except ValueError as exc:
            raise MalformedDataError(f"Invalid hex: {exc}") from exc
    return bytes(data)


def decode_pnn_record(record: bytes | bytearray | str) -> str | None:
    """Decode one EF.PNN record (TS 24.008 network-name IE)."""

    raw = _to_bytes(record)
    if not raw or all(byte == 0xFF for byte in raw):
        return None
    try:
        tlvs = parse_tlv(raw, strict=False)
    except MalformedDataError:
        return None
    for tag in (0x43, 0x45):
        tlv = find_tlv(tlvs, tag, recursive=False)
        if tlv is not None:
            try:
                text = decode_network_name(tlv.value)
            except (MalformedDataError, UnicodeDecodeError, ValueError):
                return None
            return text or None
    return None


def decode_opl_record(record: bytes | bytearray | str) -> OplEntry | None:
    raw = _to_bytes(record)
    if len(raw) < 8 or all(byte == 0xFF for byte in raw):
        return None
    try:
        plmn = decode_plmn(raw[:3])
    except MalformedDataError:
        return None
    return OplEntry(
        record=0,
        mcc=plmn.mcc,
        mnc=plmn.mnc,
        plmn=plmn.plmn,
        lac_min=raw[3:5].hex().upper(),
        lac_max=raw[5:7].hex().upper(),
        pnn_record=raw[7],
        raw=raw[:8].hex().upper(),
    )


def correlate_pnn_opl(
    pnn_records: list[str | None], opl_records: list[OplEntry]
) -> list[OplEntry]:
    correlated: list[OplEntry] = []
    for index, opl in enumerate(opl_records, start=1):
        pnn_index = opl.pnn_record
        name = None
        if pnn_index is not None and 1 <= pnn_index <= len(pnn_records):
            name = pnn_records[pnn_index - 1]
        record_number = opl.record if opl.record > 0 else index
        correlated.append(
            opl.model_copy(update={"record": record_number, "network_name": name})
        )
    return correlated


def decode_spdi(data: bytes | bytearray | str) -> list[PlmnEntry]:
    raw = _to_bytes(data)
    if not raw:
        return []
    try:
        outer = parse_tlv(raw, strict=False)
    except MalformedDataError:
        return []
    if not outer or outer[0].tag != 0xA3:
        return []
    try:
        inner = parse_tlv(outer[0].value, strict=False)
    except MalformedDataError:
        return []
    plmn_list = find_tlv(inner, 0x80, recursive=False)
    if plmn_list is None:
        return []
    values = plmn_list.value
    entries: list[PlmnEntry] = []
    for offset in range(0, len(values) - 2, 3):
        chunk = values[offset : offset + 3]
        if all(byte == 0xFF for byte in chunk):
            continue
        try:
            plmn = decode_plmn(chunk)
        except MalformedDataError:
            continue
        entries.append(
            PlmnEntry(
                mcc=plmn.mcc,
                mnc=plmn.mnc,
                plmn=plmn.plmn,
                raw=plmn.raw,
                source="EF.SPDI",
            )
        )
    return entries


def decode_spn(data: bytes | bytearray | str) -> SpnInfo:
    raw = _to_bytes(data)
    if not raw:
        raise MalformedDataError("EF.SPN is empty")
    flags = raw[0]
    payload = raw[1:17].split(b"\xff", 1)[0]
    if payload.startswith(b"\x80") and len(payload) % 2 == 1:
        text = decode_ucs2(payload[1:])
    else:
        text = decode_gsm7_unpacked(payload)
    text = text.replace("\x00", "").replace("\uffff", "").rstrip("@\xff ").strip()
    return SpnInfo(
        text=text,
        show_in_hplmn=bool(flags & 0x01),
        hide_in_oplmn=bool(flags & 0x02),
        raw=raw.hex().upper(),
    )


def decode_imsi_domain(data: bytes | bytearray | str) -> str | None:
    raw = _to_bytes(data)
    if not raw or all(byte == 0xFF for byte in raw):
        return None
    if raw[0] == 0x80 and len(raw) >= 2:
        length = raw[1]
        payload = raw[2 : 2 + length]
    else:
        payload = raw
    if not payload or all(byte == 0xFF for byte in payload):
        return None
    try:
        text = payload.decode("utf-8").replace("\x00", "").strip()
    except UnicodeDecodeError:
        return None
    if not text or not text.isprintable():
        return None
    return text
