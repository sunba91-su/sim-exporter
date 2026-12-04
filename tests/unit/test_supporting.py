from __future__ import annotations

from sim_analyzer.core.connection import ConnectionHealth, classify_error
from sim_analyzer.decoders.generic import decode_bcd, decode_gsm7, hexdump
from sim_analyzer.exceptions import NoCardError, PolicyViolationError
from sim_analyzer.security.policy import is_sensitive_file


def test_connection_health_properties() -> None:
    health = ConnectionHealth(True, 1, True, "T=0", "3B00")
    assert health.healthy is True
    assert ConnectionHealth(True, 0, False, None, None).healthy is False


def test_classify_sca_error() -> None:
    classified = classify_error(NoCardError("no card"))
    assert classified.error == "no card"
    assert classified.healthy is False


def test_classify_generic_error() -> None:
    classified = classify_error(RuntimeError("boom"))
    assert classified.error == "boom"


def test_gsm7_decoding_and_hexdump() -> None:
    assert decode_gsm7(bytes.fromhex("c8329bfd06")) == "Hello"
    assert hexdump(b"ABC")[0].startswith("0000")
    assert "ABC" in hexdump(b"ABC")[0]


def test_bcd_decoding() -> None:
    assert decode_bcd(bytes.fromhex("2143")) == "1234"
    assert decode_bcd(bytes.fromhex("21F3"), include_filler=True) == "123F"


def test_sensitive_file_policy() -> None:
    assert is_sensitive_file("EF.Ki") is True
    assert is_sensitive_file("EF.SPN") is False
    assert issubclass(PolicyViolationError, Exception)
