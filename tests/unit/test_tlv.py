from __future__ import annotations

import pytest

from sim_analyzer.core.tlv import find_tlv, parse_tlv
from sim_analyzer.exceptions import MalformedDataError


def test_parse_nested_fcp_template() -> None:
    data = bytes.fromhex(
        "622A8202782183023F00A509800171830400039E988A01058C04261A0000"
        "C60C90016083010183018183010A"
    )
    tlvs = parse_tlv(data)
    assert len(tlvs) == 1
    outer = tlvs[0]
    assert outer.tag == 0x62
    assert outer.length == 0x2A
    assert outer.raw == data
    children = parse_tlv(outer.value)
    assert find_tlv(children, 0x82).value == b"\x78\x21"
    assert find_tlv(children, 0x83).value == b"\x3F\x00"


def test_long_form_length() -> None:
    payload = b"x" * 300
    encoded = b"\x84\x82\x01\x2C" + payload
    tlvs = parse_tlv(encoded)
    assert tlvs[0].tag == 0x84
    assert tlvs[0].length == 300
    assert tlvs[0].value == payload


def test_multi_byte_tag() -> None:
    tlvs = parse_tlv(bytes.fromhex("5F2E021234"))
    assert tlvs[0].tag == 0x5F2E
    assert tlvs[0].tag_bytes == b"\x5F\x2E"
    assert tlvs[0].value == b"\x12\x34"


def test_unknown_tags_are_preserved() -> None:
    tlvs = parse_tlv(bytes.fromhex("DE020102"))
    assert tlvs[0].tag == 0xDE
    assert tlvs[0].value == b"\x01\x02"


def test_truncated_tlv_is_flagged_leniently() -> None:
    tlvs = parse_tlv(bytes.fromhex("620A0102"))
    assert tlvs[0].truncated is True
    assert tlvs[0].warning is not None


def test_truncated_tlv_raises_in_strict_mode() -> None:
    with pytest.raises(MalformedDataError):
        parse_tlv(bytes.fromhex("620A0102"), strict=True)


def test_truncated_length_field_is_flagged_leniently() -> None:
    tlvs = parse_tlv(b"\x62", strict=False)
    assert tlvs[0].truncated is True
    assert tlvs[0].warning is not None


def test_indefinite_length_is_rejected() -> None:
    with pytest.raises(MalformedDataError):
        parse_tlv(bytes.fromhex("62800102"), strict=True)


def test_empty_input() -> None:
    assert parse_tlv(b"") == []
