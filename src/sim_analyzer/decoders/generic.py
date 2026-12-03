from __future__ import annotations

from sim_analyzer.exceptions import MalformedDataError

GSM7_BASIC = (
    "@£$¥èéùìòÇ\nØø\rÅå"
    "Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ"
    " !\"#¤%&'()*+,-./"
    "0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNO"
    "PQRSTUVWXYZÄÖÑÜ§"
    "¿abcdefghijklmno"
    "pqrstuvwxyzäöñüà"
)
GSM7_EXTENSION = {
    0x0A: "\f",
    0x14: "^",
    0x28: "{",
    0x29: "}",
    0x2F: "\\",
    0x3C: "[",
    0x3D: "~",
    0x3E: "]",
    0x40: "|",
    0x65: "€",
}


def gsm7_unpack(packed: bytes, spare_bits: int = 0) -> bytes:
    if not 0 <= spare_bits <= 7:
        raise ValueError("spare_bits must be 0..7")
    packed_int = int.from_bytes(packed + b"\x01", "little")
    septets = (len(packed) * 8 - spare_bits) // 7
    return bytes((packed_int >> (index * 7)) & 0x7F for index in range(septets))


def decode_gsm7(packed: bytes, spare_bits: int = 0) -> str:
    septets = gsm7_unpack(packed, spare_bits)
    out: list[str] = []
    escaped = False
    for septet in septets:
        if escaped:
            out.append(GSM7_EXTENSION.get(septet, " "))
            escaped = False
        elif septet == 0x1B:
            escaped = True
        else:
            out.append(GSM7_BASIC[septet])
    return "".join(out)


def decode_gsm7_unpacked(data: bytes) -> str:
    """Decode one-septet-per-octet strings such as EF.SPN text."""

    out: list[str] = []
    for byte in data:
        septet = byte & 0x7F
        out.append(GSM7_BASIC[septet])
    return "".join(out)


def decode_ucs2(data: bytes) -> str:
    if len(data) % 2:
        data = data[:-1]
    return data.decode("utf-16-be", errors="replace")


def decode_network_name(value: bytes) -> str:
    if not value:
        raise MalformedDataError("Network name is empty")
    header = value[0]
    coding_scheme = (header >> 4) & 0x07
    spare_bits = header & 0x07
    if coding_scheme == 0:
        text = decode_gsm7(value[1:], spare_bits)
    elif coding_scheme == 1:
        text = decode_ucs2(value[1:])
    else:
        raise MalformedDataError(f"Unsupported network-name coding scheme {coding_scheme}")
    return text.replace("\x00", "").replace("\uffff", "").rstrip("@ ")


def hexdump(data: bytes, width: int = 16) -> list[str]:
    lines: list[str] = []
    for offset in range(0, len(data), width):
        chunk = data[offset : offset + width]
        hex_part = " ".join(f"{byte:02X}" for byte in chunk).ljust(width * 3 - 1)
        ascii_part = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
        lines.append(f"{offset:04X}  {hex_part}  {ascii_part}")
    return lines


def decode_bcd(data: bytes, *, include_filler: bool = False) -> str:
    digits: list[str] = []
    for byte in data:
        for nibble in (byte & 0x0F, byte >> 4):
            if nibble == 0x0F:
                if include_filler:
                    digits.append("F")
                continue
            if nibble > 9:
                raise MalformedDataError(f"Non-decimal BCD nibble 0x{nibble:X}")
            digits.append(str(nibble))
    return "".join(digits)
