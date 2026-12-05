from __future__ import annotations

import pytest

from sim_analyzer.core.raw_apdu import (
    is_read_only_apdu,
    parse_raw_apdu,
    sanitize_raw_apdu,
    sanitize_raw_response,
)
from sim_analyzer.core.write_authorization import (
    WRITE_CONFIRMATION_PHRASE,
    WriteAuthorization,
)
from sim_analyzer.exceptions import MalformedDataError


@pytest.mark.parametrize(
    "raw",
    [
        "00A40004023F00",
        "00C000002C",
        "00D6000004DEADBEEF",
        "00B0000000",
        "00B000000000000100",
    ],
)
def test_raw_apdu_round_trip(raw: str) -> None:
    apdu = parse_raw_apdu(raw)
    assert apdu.to_bytes().hex().upper() == raw


def test_parse_data_plus_le() -> None:
    apdu = parse_raw_apdu("00D6000004DEADBEEF10")
    assert apdu.data == bytes.fromhex("DEADBEEF")
    assert apdu.le == 0x10


def test_parse_extended_data() -> None:
    apdu = parse_raw_apdu("00D60000000001AA")
    assert apdu.extended is True
    assert apdu.data == bytes.fromhex("AA")
    assert apdu.to_bytes().hex().upper() == "00D60000000001AA"


@pytest.mark.parametrize("raw", ["", "00A4", "00A4000405AA", "00D6000004DEAD"])
def test_malformed_raw_apdu(raw: str) -> None:
    with pytest.raises(MalformedDataError):
        parse_raw_apdu(raw)


def test_read_only_classification() -> None:
    assert is_read_only_apdu(parse_raw_apdu("00B0000000")) is True
    assert is_read_only_apdu(parse_raw_apdu("00D6000000")) is False


def test_verify_payload_is_redacted() -> None:
    apdu = parse_raw_apdu("002000010431323334")
    sanitized = sanitize_raw_apdu(apdu)
    assert "31323334" not in sanitized
    assert "redacted" in sanitized.lower()
    assert sanitized.startswith("00200001")


def test_credential_responses_are_redacted() -> None:
    apdu = parse_raw_apdu("0082000008AABBCCDDEEFF0011")
    assert sanitize_raw_response(apdu, "DEADBEEF") == "<response redacted>"
    assert sanitize_raw_response(parse_raw_apdu("00B0000000"), "AABB") == "AABB"


def test_write_authorization_requires_every_gate() -> None:
    valid = WriteAuthorization(
        enabled=True,
        phrase=WRITE_CONFIRMATION_PHRASE,
        operator_confirmed=True,
        source="cli",
    )
    assert valid.authorized is True
    assert valid.model_copy(update={"enabled": False}).authorized is False
    assert valid.model_copy(update={"phrase": "yes"}).authorized is False
    assert valid.model_copy(update={"operator_confirmed": False}).authorized is False
