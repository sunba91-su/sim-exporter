from __future__ import annotations

import pytest

from sim_analyzer.config import AppConfig
from sim_analyzer.core.apdu import CommandAPDU
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.fcp import parse_fcp
from sim_analyzer.core.policy import APDUPolicy
from sim_analyzer.core.tlv import parse_tlv
from sim_analyzer.decoders.network import (
    decode_imsi_domain,
    decode_opl_record,
    decode_pnn_record,
    decode_spdi,
    decode_spn,
)
from sim_analyzer.decoders.plmn import (
    decode_plmn,
    decode_xplmn_act,
    encode_plmn,
    lookup_country,
    lookup_network,
)
from sim_analyzer.decoders.services import decode_service_table
from sim_analyzer.exceptions import CardRemovedError, MalformedDataError, PolicyViolationError
from sim_analyzer.security.redaction import Redactor, mask_identifier, stable_fingerprint
from sim_analyzer.testing.mock_backend import MockCardBackend


@pytest.mark.parametrize("raw", ["", "34", "34F2GG", "FFFF00"])
def test_invalid_plmn_values(raw: str) -> None:
    with pytest.raises((MalformedDataError, ValueError)):
        decode_plmn(raw)


def test_invalid_encode_plmn() -> None:
    with pytest.raises(ValueError):
        encode_plmn("12", "20")
    with pytest.raises(ValueError):
        encode_plmn("432", "1")
    with pytest.raises(ValueError):
        encode_plmn("432", "20A")


def test_xplmn_short_and_country_lookup() -> None:
    with pytest.raises(MalformedDataError):
        decode_xplmn_act(b"\x00")
    assert lookup_country("432") == "Iran"
    assert lookup_country("000") is None
    assert lookup_network("000", "00") is None


def test_network_decoder_rejects_malformed() -> None:
    assert decode_pnn_record(b"\x43\x10\x00") is None
    assert decode_pnn_record(b"\x43\x02\xF4\x00") is None
    assert decode_opl_record(b"\x01") is None
    assert decode_spdi(b"not-tlv") == []
    assert decode_spdi(b"\x80\x00") == []
    with pytest.raises(MalformedDataError):
        decode_spn(b"")
    assert decode_imsi_domain(b"\xff\xfe") is None


def test_spn_ucs2_and_pnn_short_name() -> None:
    text = "SHATEL"
    spn = decode_spn(b"\x01\x80" + text.encode("utf-16-be") + b"\xff\xff")
    assert "SHATEL" in spn.text
    value = b"\x90" + text.encode("utf-16-be")
    record = b"\x45" + bytes([len(value)]) + value
    assert decode_pnn_record(record) == text


def test_service_table_errors_and_sim_table() -> None:
    with pytest.raises(MalformedDataError):
        decode_service_table("ZZ", "UST")
    table = decode_service_table(b"\x01", "SST")
    assert table.name == "SIM Service Table"
    assert table.entries[0].name == "CHV1 disable function"


def test_redactor_edge_cases() -> None:
    assert Redactor(redact=False).redact({"iccid": "123"}) == {"iccid": "123"}
    assert mask_identifier("") == ""
    assert mask_identifier("12") == "**"
    assert mask_identifier("123456") == "1****6"
    assert stable_fingerprint("x") == stable_fingerprint("x")


def test_fcp_and_tlv_strict_errors() -> None:
    with pytest.raises(MalformedDataError):
        parse_tlv(b"\x62", strict=True)
    with pytest.raises((MalformedDataError, ValueError)):
        parse_fcp(b"")
    with pytest.raises(MalformedDataError):
        parse_fcp("ZZ")


def test_policy_additional_edges() -> None:
    policy = APDUPolicy()
    with pytest.raises(PolicyViolationError):
        policy.authorize(CommandAPDU(0x00, 0xAA, 0, 0))
    with pytest.raises(PolicyViolationError):
        policy.authorize(CommandAPDU(0x00, 0xB2, 1, 0x00))
    with pytest.raises(PolicyViolationError):
        policy.authorize(CommandAPDU(0x00, 0xC0, 1, 0))
    with pytest.raises(PolicyViolationError):
        policy.authorize(CommandAPDU(0x00, 0xF2, 1, 0))


def test_card_session_transparent_read_and_disconnect() -> None:
    session = CardSession(MockCardBackend(), AppConfig())
    session.connect()
    session.select_file(0x2FE2)
    data = session.read_transparent(10)
    assert data
    session.disconnect()
    assert session.connected is False


def test_card_session_get_response_and_errors() -> None:
    session = CardSession(MockCardBackend(), AppConfig())
    session.connect()
    assert session.get_response().status_word in (0x6985, 0x9000)
    session.disconnect()
    with pytest.raises(CardRemovedError):
        session.read_binary(0, 1)
