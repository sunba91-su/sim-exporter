from __future__ import annotations

import pytest

from sim_analyzer.core.fcp import parse_fcp
from sim_analyzer.exceptions import MalformedDataError
from sim_analyzer.models import FileStructure

VERIFIED_MF = (
    "622A8202782183023F00A509800171830400039E988A01058C04261A0000"
    "C60C90016083010183018183010A"
)


def test_verified_master_file_fcp() -> None:
    fcp = parse_fcp(bytes.fromhex(VERIFIED_MF))
    assert fcp.file_id == "3F00"
    assert fcp.structure == FileStructure.DF
    assert fcp.lifecycle == "operational_activated"
    assert fcp.uicc_characteristics == "71"
    assert fcp.available_memory == 237208
    assert fcp.security_attributes["compact"] == "261A0000"
    assert fcp.raw_tlvs


def test_transparent_ef_fcp() -> None:
    raw = bytes.fromhex("620F800200208202412183026F468A0105")
    fcp = parse_fcp(raw)
    assert fcp.size == 32
    assert fcp.structure == FileStructure.TRANSPARENT
    assert fcp.file_id == "6F46"
    assert fcp.lifecycle == "operational_activated"


def test_linear_fixed_fcp() -> None:
    raw = bytes.fromhex("6218800200208205422100110A83026F468A01058C0400000000")
    fcp = parse_fcp(raw)
    assert fcp.structure == FileStructure.LINEAR_FIXED
    assert fcp.record_length == 17
    assert fcp.record_count == 10


def test_cyclic_fcp() -> None:
    raw = bytes.fromhex("6212800200108205462100080583026F808A0105")
    fcp = parse_fcp(raw)
    assert fcp.structure == FileStructure.CYCLIC


def test_ber_tlv_fcp() -> None:
    raw = bytes.fromhex("620F800200208202392183026F468A0105")
    fcp = parse_fcp(raw)
    assert fcp.structure == FileStructure.BER_TLV


def test_rejects_non_fcp_outer_tag() -> None:
    with pytest.raises(MalformedDataError):
        parse_fcp(bytes.fromhex("83023F00"))


def test_rejects_truncated_fcp() -> None:
    with pytest.raises(MalformedDataError):
        parse_fcp(bytes.fromhex("622A8202"))


def test_unknown_lifecycle_is_preserved() -> None:
    raw = bytes.fromhex("620B8002001083023F008A01FF")
    fcp = parse_fcp(raw)
    assert fcp.lifecycle is not None
    assert "FF" in fcp.lifecycle
