from __future__ import annotations

from dataclasses import dataclass

from sim_analyzer.exceptions import MalformedDataError


@dataclass(frozen=True, slots=True)
class StatusWordInfo:
    code: int
    hex: str
    meaning: str
    category: str
    success: bool = False
    needs_get_response: bool = False
    remaining_length: int | None = None
    corrected_le: int | None = None
    retryable: bool = False


def decode_status_word(sw: int) -> StatusWordInfo:
    """Decode ISO/IEC 7816-4 status words without flattening distinct errors."""

    if not 0 <= sw <= 0xFFFF:
        raise ValueError(f"Status word out of range: {sw!r}")
    hex_sw = f"{sw:04X}"
    if sw == 0x9000:
        return StatusWordInfo(sw, hex_sw, "Success", "success", success=True)
    if 0x6100 <= sw <= 0x61FF:
        remaining = sw & 0xFF
        return StatusWordInfo(
            sw,
            hex_sw,
            f"More data available: {remaining} bytes (GET RESPONSE required)",
            "more_data",
            needs_get_response=True,
            remaining_length=remaining,
        )
    if 0x9F00 <= sw <= 0x9FFF:
        remaining = sw & 0xFF
        return StatusWordInfo(
            sw,
            hex_sw,
            f"More data available ({remaining} bytes); T=0 GET RESPONSE handling",
            "more_data",
            needs_get_response=True,
            remaining_length=remaining,
        )
    if 0x6C00 <= sw <= 0x6CFF:
        return StatusWordInfo(
            sw,
            hex_sw,
            f"Wrong length; retry with Le={sw & 0xFF}",
            "wrong_length",
            corrected_le=sw & 0xFF,
            retryable=True,
        )

    exact = {
        0x6282: ("End of file reached before reading Le bytes", "warning", False),
        0x6982: ("Security status not satisfied", "access", False),
        0x6985: ("Conditions of use not satisfied", "access", False),
        0x6A82: ("File not found or application not found", "not_found", False),
        0x6A83: ("Record not found", "not_found", False),
        0x6A86: ("Incorrect P1/P2 parameters", "parameter", False),
        0x6A87: ("Lc inconsistent with P1/P2", "parameter", False),
        0x6D00: ("Instruction not supported or invalid", "unsupported", False),
        0x6E00: ("Class not supported", "unsupported", False),
        0x6700: ("Wrong length", "wrong_length", False),
        0x6881: ("Logical channel not supported", "unsupported", False),
        0x6986: ("Command not allowed (no current EF)", "access", False),
    }
    if sw in exact:
        meaning, category, retryable = exact[sw]
        return StatusWordInfo(sw, hex_sw, meaning, category, retryable=retryable)
    return StatusWordInfo(sw, hex_sw, f"Unknown status word {hex_sw}", "error")


def ensure_response_tuple(value: object) -> tuple[bytes, int, int]:
    """Validate the PySCard ``(data, sw1, sw2)`` response shape."""

    if not isinstance(value, tuple) or len(value) != 3:
        raise MalformedDataError("Smart card response is not a (data, sw1, sw2) tuple")
    data, sw1, sw2 = value
    if isinstance(data, (bytes, bytearray)) or (isinstance(data, list) and all(isinstance(item, int) and 0 <= item <= 0xFF for item in data)):
        response_data = bytes(data)
    else:
        raise MalformedDataError("Smart card response data is not a byte sequence")
    if not isinstance(sw1, int) or not isinstance(sw2, int):
        raise MalformedDataError("Smart card status bytes are not integers")
    if not 0 <= sw1 <= 0xFF or not 0 <= sw2 <= 0xFF:
        raise MalformedDataError("Smart card status byte out of range")
    return response_data, sw1, sw2
