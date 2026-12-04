from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
from typing import cast

from sim_analyzer.exceptions import MalformedDataError
from sim_analyzer.models import PlmnEntry


@dataclass(frozen=True, slots=True)
class PlmnInfo:
    mcc: str
    mnc: str
    plmn: str
    mnc_digits: int
    raw: str


def _to_bytes(data: bytes | bytearray | str) -> bytes:
    if isinstance(data, str):
        try:
            return bytes.fromhex(data.replace(" ", ""))
        except ValueError as exc:
            raise MalformedDataError(f"Invalid PLMN hex: {exc}") from exc
    return bytes(data)


def decode_plmn(data: bytes | bytearray | str) -> PlmnInfo:
    raw = _to_bytes(data)
    if len(raw) < 3:
        raise MalformedDataError("PLMN requires exactly three bytes")
    raw = raw[:3]
    try:
        mcc = _decimal(raw[0] & 0x0F) + _decimal(raw[0] >> 4) + _decimal(raw[1] & 0x0F)
        first = _decimal(raw[2] & 0x0F)
        second = _decimal(raw[2] >> 4)
        third_nibble = raw[1] >> 4
    except IndexError as exc:  # pragma: no cover - guarded by length check
        raise MalformedDataError("PLMN is truncated") from exc
    mnc_digits = 3
    if third_nibble == 0x0F:
        mnc_digits = 2
        mnc = f"{first}{second}"
    else:
        mnc = f"{first}{second}{_decimal(third_nibble)}"
    return PlmnInfo(
        mcc=mcc,
        mnc=mnc,
        plmn=f"{mcc}-{mnc}",
        mnc_digits=mnc_digits,
        raw=raw.hex().upper(),
    )


def _decimal(nibble: int) -> str:
    if not 0 <= nibble <= 9:
        raise MalformedDataError(f"Invalid BCD PLMN nibble 0x{nibble:X}")
    return str(nibble)


def encode_plmn(mcc: str, mnc: str) -> bytes:
    mcc = mcc.strip()
    mnc = mnc.strip()
    if len(mcc) != 3 or not mcc.isdigit():
        raise ValueError("MCC must be exactly three decimal digits")
    if not 2 <= len(mnc) <= 3 or not mnc.isdigit():
        raise ValueError("MNC must be two or three decimal digits")
    mnc_padded = mnc + "F" if len(mnc) == 2 else mnc
    return bytes.fromhex(
        mcc[1] + mcc[0] + mnc_padded[2] + mcc[2] + mnc_padded[1] + mnc_padded[0]
    )


def decode_act(value: int) -> list[str]:
    selected: set[str] = set()
    if value & (1 << 15):
        selected.add("UTRAN")
    if value & (1 << 11):
        selected.add("NG-RAN")
    eutran_bits = value & 0x7000
    if eutran_bits in (0x4000, 0x7000):
        selected.update({"E-UTRAN WB-S1", "E-UTRAN NB-S1"})
    elif eutran_bits == 0x5000:
        selected.add("E-UTRAN NB-S1")
    elif eutran_bits == 0x6000:
        selected.add("E-UTRAN WB-S1")
    if value & (1 << 6):
        selected.add("GSM COMPACT")
    if value & (1 << 5):
        selected.add("cdma2000 HRPD")
    if value & (1 << 4):
        selected.add("cdma2000 1xRTT")
    gsm_bits = value & 0x008C
    if gsm_bits in (0x0080, 0x008C):
        selected.update({"GSM", "EC-GSM-IoT"})
    elif gsm_bits == 0x0084:
        selected.add("GSM")
    elif gsm_bits == 0x0086:
        selected.add("EC-GSM-IoT")
    return sorted(selected)


def decode_xplmn_act(data: bytes | bytearray | str) -> PlmnEntry:
    raw = _to_bytes(data)
    if len(raw) < 5:
        raise MalformedDataError("PLMN with access technology requires five bytes")
    plmn = decode_plmn(raw[:3])
    act_value = int.from_bytes(raw[3:5], "big")
    return PlmnEntry(
        mcc=plmn.mcc,
        mnc=plmn.mnc,
        plmn=plmn.plmn,
        access_technologies=decode_act(act_value),
        raw=raw[:5].hex().upper(),
    )


@lru_cache(maxsize=1)
def _network_db() -> dict[str, dict[str, object]]:
    path = files("sim_analyzer.data").joinpath("mcc_mnc.json")
    return cast(dict[str, dict[str, object]], json.loads(path.read_text(encoding="utf-8")))


def lookup_network(mcc: str, mnc: str) -> str | None:
    country = _network_db().get(mcc)
    if not country:
        return None
    networks = country.get("networks", {})
    if not isinstance(networks, dict):
        return None
    name = networks.get(mnc)
    return str(name) if name else None


def lookup_country(mcc: str) -> str | None:
    country = _network_db().get(mcc)
    if not country:
        return None
    name = country.get("name")
    return str(name) if name else None
