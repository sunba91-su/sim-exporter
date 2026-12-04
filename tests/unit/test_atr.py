from __future__ import annotations

import pytest

from sim_analyzer.core.atr import parse_atr
from sim_analyzer.exceptions import MalformedDataError

VERIFIED_ATR = "3B9F96801F878031E073FE211B674A4C7530370259BF"


def test_verified_atr_is_decomposed_without_vendor_claims() -> None:
    info = parse_atr(VERIFIED_ATR)
    assert info.raw == " ".join(VERIFIED_ATR[i : i + 2] for i in range(0, len(VERIFIED_ATR), 2))
    assert info.convention == "direct"
    assert info.protocol == "T=0"
    assert info.historical_bytes == "8031E073FE211B674A4C7530370259"
    assert "TA1=96" in info.interface_bytes
    assert "TD1=80" in info.interface_bytes
    assert info.tck == "BF"
    assert info.checksum_valid is True
    assert info.fi == 9
    assert info.di == 6
    assert info.clock_hz == 3_700_000
    assert info.bit_rate == pytest.approx(231_250)
    assert not any("manufacturer" in warning.lower() for warning in info.warnings)


def test_atr_accepts_spaced_hex() -> None:
    info = parse_atr(" ".join(VERIFIED_ATR[i : i + 2] for i in range(0, len(VERIFIED_ATR), 2)))
    assert info.raw.replace(" ", "") == VERIFIED_ATR


def test_atr_rejects_too_short_input() -> None:
    with pytest.raises(MalformedDataError):
        parse_atr("3B")


def test_atr_rejects_non_hex() -> None:
    with pytest.raises(MalformedDataError):
        parse_atr("3B ZZ")


def test_minimal_atr_has_warnings_not_invented_capabilities() -> None:
    info = parse_atr("3B00")
    assert info.convention == "direct"
    assert info.historical_bytes == ""
    assert info.tck is None
    assert info.checksum_valid is None
    assert info.warnings


def test_inverse_convention_is_identified() -> None:
    info = parse_atr("3F00")
    assert info.convention == "inverse"
