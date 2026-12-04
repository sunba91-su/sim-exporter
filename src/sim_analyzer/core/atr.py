from __future__ import annotations

from dataclasses import dataclass, field

from sim_analyzer.exceptions import MalformedDataError

# ISO/IEC 7816-3 TA1 Fi/Di table. F is the clock-rate conversion factor.
FI_TABLE = {
    0: 372,
    1: 372,
    2: 558,
    3: 744,
    4: 1116,
    5: 1488,
    6: 1860,
    7: 2232,
    8: 2976,
    9: 512,
    10: 768,
    11: 1024,
    12: 1536,
    13: 2048,
    14: 3072,
    15: 0,  # RFU
}
DI_TABLE = {
    0: 1,
    1: 1,
    2: 2,
    3: 4,
    4: 8,
    5: 16,
    6: 32,
    7: 64,
    8: 12,
    9: 20,
    10: 0,
    11: 0,
    12: 0,
    13: 0,
    14: 0,
    15: 0,
}


@dataclass(slots=True)
class ATRParseResult:
    raw: str
    convention: str
    protocol: str
    interface_bytes: list[str] = field(default_factory=list)
    historical_bytes: str = ""
    tck: str | None = None
    checksum_valid: bool | None = None
    fi: int | None = None
    di: int | None = None
    clock_hz: float | None = None
    bit_rate: float | None = None
    warnings: list[str] = field(default_factory=list)
    proprietary: list[str] = field(default_factory=list)


def _normalize(hex_value: str | bytes | bytearray) -> bytes:
    if isinstance(hex_value, (bytes, bytearray)):
        return bytes(hex_value)
    cleaned = hex_value.replace(" ", "").replace(":", "").replace("-", "").strip()
    if not cleaned:
        raise MalformedDataError("ATR is empty")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise MalformedDataError(f"ATR contains invalid hexadecimal: {exc}") from exc


def parse_atr(atr: str | bytes | bytearray, *, clock_hz: float = 3_700_000) -> ATRParseResult:
    """Parse an ATR into standard fields without guessing vendor identity."""

    data = _normalize(atr)
    if len(data) < 2:
        raise MalformedDataError("ATR must contain at least TS and T0")

    ts = data[0]
    if ts == 0x3B:
        convention = "direct"
    elif ts == 0x3F:
        convention = "inverse"
    else:
        raise MalformedDataError(f"Invalid ATR TS byte 0x{ts:02X}")

    t0 = data[1]
    historical_count = t0 & 0x0F
    warnings: list[str] = []
    interfaces: list[str] = []
    protocols: list[int] = []
    first_ta: int | None = None
    pos = 2
    current = t0
    level = 1
    needs_tck = False

    try:
        while True:
            if current & 0x10:
                ta = data[pos]
                pos += 1
                interfaces.append(f"TA{level}={ta:02X}")
                if first_ta is None:
                    first_ta = ta
            if current & 0x20:
                tb = data[pos]
                pos += 1
                interfaces.append(f"TB{level}={tb:02X}")
            if current & 0x40:
                tc = data[pos]
                pos += 1
                interfaces.append(f"TC{level}={tc:02X}")
            if current & 0x80:
                td = data[pos]
                pos += 1
                interfaces.append(f"TD{level}={td:02X}")
                protocol = td & 0x0F
                protocols.append(protocol)
                if protocol != 0:
                    needs_tck = True
                current = td
                level += 1
            else:
                break
    except IndexError as exc:
        raise MalformedDataError("ATR ends while interface bytes are still promised") from exc

    historical = data[pos : pos + historical_count]
    if len(historical) != historical_count:
        warnings.append(
            f"ATR declares {historical_count} historical bytes but only {len(historical)} are present"
        )
    pos += len(historical)
    extra = data[pos:]
    tck: int | None = None
    checksum_valid: bool | None = None
    if extra:
        tck = extra[0]
        # Real GSM/UICC ATRs commonly use the legacy checksum convention that
        # XORs T0..TCK while excluding TS. Accept either standard TS-inclusive
        # or the observed legacy convention, and say which was used.
        xor_all = 0
        for byte in data[:-1] if not needs_tck else data:
            xor_all ^= byte
        tck_index = data.index(tck, pos)
        xor_t0 = 0
        for byte in data[1 : tck_index + 1]:
            xor_t0 ^= byte
        checksum_valid = xor_all == 0 or xor_t0 == 0
        if not checksum_valid:
            warnings.append("TCK checksum validation failed")
        elif xor_all != 0:
            warnings.append("TCK validated using the legacy T0..TCK XOR convention (TS excluded)")
        if len(extra) > 1:
            warnings.append(f"{len(extra) - 1} trailing ATR byte(s) after TCK were preserved but not decoded")
    elif needs_tck:
        warnings.append("ATR indicates a protocol requiring TCK, but no TCK is present")

    if first_ta is None:
        warnings.append("No TA1 interface byte; card clock/bit-rate factors are unavailable")
    if not interfaces:
        warnings.append("ATR contains no interface bytes")
    if convention == "inverse":
        warnings.append("Inverse convention ATR; historical byte semantics are card-specific")

    protocol_name = "unknown"
    if protocols and protocols[0] in (0, 1):
        protocol_name = f"T={protocols[0]}"
    elif not protocols:
        protocol_name = "T=0 (default, not explicitly indicated)"
        warnings.append("No TD protocol indicator; ISO default T=0 assumed by convention")

    fi = di = None
    bit_rate = None
    if first_ta is not None:
        fi = (first_ta >> 4) & 0x0F
        di = first_ta & 0x0F
        f_value = FI_TABLE.get(fi, 0)
        d_value = DI_TABLE.get(di, 0)
        if f_value and d_value:
            bit_rate = (clock_hz * d_value) / f_value
        else:
            warnings.append("TA1 contains reserved Fi/Di values")
    if len(set(protocols)) > 1:
        warnings.append(f"ATR carries multiple protocol indicators {protocols}; connection protocol wins")

    return ATRParseResult(
        raw=" ".join(f"{byte:02X}" for byte in data),
        convention=convention,
        protocol=protocol_name,
        interface_bytes=interfaces,
        historical_bytes=historical.hex().upper(),
        tck=f"{tck:02X}" if tck is not None else None,
        checksum_valid=checksum_valid,
        fi=fi,
        di=di,
        clock_hz=clock_hz if first_ta is not None else None,
        bit_rate=bit_rate,
        warnings=warnings,
    )
