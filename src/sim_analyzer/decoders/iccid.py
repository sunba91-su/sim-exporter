from __future__ import annotations

from dataclasses import dataclass

from sim_analyzer.exceptions import MalformedDataError


@dataclass(frozen=True, slots=True)
class IccidInfo:
    iccid: str
    checksum_valid: bool | None
    raw: str
    digits: int


def _to_bytes(data: bytes | bytearray | str) -> bytes:
    if isinstance(data, str):
        try:
            return bytes.fromhex(data.replace(" ", ""))
        except ValueError as exc:
            raise MalformedDataError(f"Invalid ICCID hex: {exc}") from exc
    return bytes(data)


def luhn_valid(number: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(number)):
        digit = int(char)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def decode_iccid(data: bytes | bytearray | str) -> IccidInfo:
    """Decode the nibble-swapped BCD ICCID (TS 102 221 EF.ICCID)."""

    raw = _to_bytes(data)
    if not raw:
        raise MalformedDataError("ICCID is empty")
    digits: list[str] = []
    for byte in raw:
        low = byte & 0x0F
        high = (byte >> 4) & 0x0F
        if low == 0x0F and high == 0x0F:
            continue
        if low != 0x0F:
            digits.append(_nibble(low))
        if high != 0x0F:
            digits.append(_nibble(high))
    if not digits:
        raise MalformedDataError("ICCID contains no digits")
    number = "".join(digits)
    checksum = luhn_valid(number) if len(number) >= 2 else None
    return IccidInfo(
        iccid=number,
        checksum_valid=checksum,
        raw=raw.hex().upper(),
        digits=len(number),
    )


def _nibble(value: int) -> str:
    if not 0 <= value <= 9:
        raise MalformedDataError(f"ICCID contains non-decimal nibble 0x{value:X}")
    return str(value)
