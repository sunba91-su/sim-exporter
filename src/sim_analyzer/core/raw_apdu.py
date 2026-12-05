from __future__ import annotations

from sim_analyzer.core.apdu import CommandAPDU
from sim_analyzer.exceptions import MalformedDataError

READ_ONLY_INS = frozenset({0xA4, 0xB0, 0xB2, 0xC0, 0xF2})
CREDENTIAL_INS = frozenset({0x20, 0x24, 0x82, 0x88, 0xD0})


def _normalize(hex_text: str) -> bytes:
    cleaned = hex_text.replace(" ", "").replace(":", "").replace("-", "").strip()
    if not cleaned:
        raise MalformedDataError("APDU is empty")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise MalformedDataError(f"Invalid APDU hex: {exc}") from exc


def parse_raw_apdu(hex_text: str) -> CommandAPDU:
    """Parse an APDU exactly as supplied without applying policy."""

    raw = _normalize(hex_text)
    if len(raw) < 4:
        raise MalformedDataError("APDU must contain at least CLA INS P1 P2")
    cla, ins, p1, p2 = raw[:4]
    if len(raw) == 4:
        return CommandAPDU(cla, ins, p1, p2)
    if len(raw) == 5:
        return CommandAPDU(cla, ins, p1, p2, le=raw[4])
    p3 = raw[4]
    if p3 != 0:
        data_length = p3
        if len(raw) == 5 + data_length:
            return CommandAPDU(cla, ins, p1, p2, data=raw[5:])
        if len(raw) == 6 + data_length:
            return CommandAPDU(cla, ins, p1, p2, data=raw[5:-1], le=raw[-1])
        raise MalformedDataError(
            f"APDU length mismatch: P3={p3}, total bytes={len(raw)}"
        )
    if len(raw) < 7:
        raise MalformedDataError("Extended APDU is missing its length field")
    data_length = int.from_bytes(raw[5:7], "big")
    data_start = 7
    data_end = data_start + data_length
    if data_length == 0:
        if len(raw) == 7:
            return CommandAPDU(cla, ins, p1, p2, extended=True)
        if len(raw) == 9:
            return CommandAPDU(cla, ins, p1, p2, le=int.from_bytes(raw[7:9], "big"), extended=True)
        raise MalformedDataError("Extended APDU has an invalid no-data length")
    if len(raw) == data_end:
        return CommandAPDU(cla, ins, p1, p2, data=raw[data_start:data_end], extended=True)
    if len(raw) == data_end + 2:
        return CommandAPDU(
            cla,
            ins,
            p1,
            p2,
            data=raw[data_start:data_end],
            le=int.from_bytes(raw[data_end : data_end + 2], "big"),
            extended=True,
        )
    raise MalformedDataError(
        f"Extended APDU length mismatch: Lc={data_length}, total bytes={len(raw)}"
    )


def is_read_only_apdu(apdu: CommandAPDU) -> bool:
    return apdu.ins in READ_ONLY_INS


def sanitize_raw_apdu(apdu: CommandAPDU) -> str:
    header = f"{apdu.cla:02X}{apdu.ins:02X}{apdu.p1:02X}{apdu.p2:02X}"
    if apdu.ins in CREDENTIAL_INS:
        return f"{header} <data redacted>"
    return apdu.hex()


def sanitize_raw_response(apdu: CommandAPDU, response_hex: str) -> str:
    if apdu.ins in CREDENTIAL_INS:
        return "<response redacted>"
    return response_hex
