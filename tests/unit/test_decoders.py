from __future__ import annotations

import pytest

from sim_analyzer.decoders.iccid import decode_iccid
from sim_analyzer.decoders.network import (
    correlate_pnn_opl,
    decode_imsi_domain,
    decode_opl_record,
    decode_pnn_record,
    decode_spdi,
    decode_spn,
)
from sim_analyzer.decoders.plmn import (
    decode_act,
    decode_plmn,
    decode_xplmn_act,
    encode_plmn,
    lookup_network,
)
from sim_analyzer.decoders.services import decode_service_table
from sim_analyzer.exceptions import MalformedDataError
from sim_analyzer.models import OplEntry


def test_iccid_decodes_nibble_swapped_bcd_and_luhn() -> None:
    info = decode_iccid(bytes.fromhex("989444000000115513F4"))
    assert info.iccid == "8949440000001155314"
    assert info.checksum_valid is True
    assert info.raw == "989444000000115513F4"


def test_iccid_rejects_empty() -> None:
    with pytest.raises(MalformedDataError):
        decode_iccid(b"")


def test_iccid_flags_bad_luhn() -> None:
    info = decode_iccid(bytes.fromhex("98944400000011551300"))
    assert info.checksum_valid is False


@pytest.mark.parametrize(
    ("raw", "plmn", "mnc_digits"),
    [
        ("34F280", "432-08", 2),
        ("34F202", "432-20", 2),
        ("34F210", "432-01", 2),
        ("216354", "123-456", 3),
    ],
)
def test_plmn_decoding(raw: str, plmn: str, mnc_digits: int) -> None:
    info = decode_plmn(bytes.fromhex(raw))
    assert info.plmn == plmn
    assert info.mnc_digits == mnc_digits
    assert info.raw == raw


def test_plmn_round_trip() -> None:
    for mcc, mnc in [("432", "20"), ("123", "456"), ("310", "260")]:
        assert decode_plmn(encode_plmn(mcc, mnc)).mcc == mcc
        assert decode_plmn(encode_plmn(mcc, mnc)).mnc == mnc


def test_access_technology_bits() -> None:
    acts = decode_act(0x8000)
    assert "UTRAN" in acts
    assert "NG-RAN" in decode_act(0x0800)
    assert "GSM" in decode_act(0x0080)


def test_xplmn_act() -> None:
    entry = decode_xplmn_act(bytes.fromhex("34F2028000"))
    assert entry.plmn == "432-20"
    assert "UTRAN" in entry.access_technologies


def test_lookup_network() -> None:
    assert lookup_network("432", "20") == "Irancell"
    assert lookup_network("999", "999") is None


def test_shatel_spdi_fixture() -> None:
    raw = bytes.fromhex("A30B800934F28034F20234F210" + "FF" * 16)
    entries = decode_spdi(raw)
    assert [entry.plmn for entry in entries] == ["432-08", "432-20", "432-01"]


def test_spdi_rejects_malformed_without_crashing() -> None:
    assert decode_spdi(bytes.fromhex("A30B80")) == []


def test_pnn_gsm7_reference_vector() -> None:
    assert decode_pnn_record(bytes.fromhex("430584c330bc0c")) == "Cape"


def test_pnn_ucs2_record() -> None:
    text = "smart SHATELmobile+"
    payload = b"\x90" + text.encode("utf-16-be")
    record = b"\x43" + bytes([len(payload)]) + payload
    assert decode_pnn_record(record.ljust(32, b"\xff")) == text


def test_pnn_unused_record() -> None:
    assert decode_pnn_record(b"\xff" * 24) is None


def test_opl_records_and_correlation() -> None:
    record = decode_opl_record(bytes.fromhex("34F2020000FFFE01"))
    assert record is not None
    assert record.plmn == "432-20"
    assert record.lac_min == "0000"
    assert record.lac_max == "FFFE"
    assert record.pnn_record == 1
    assert record.network_name is None

    opl = [
        decode_opl_record(bytes.fromhex("34F2020000FFFE01")),
        decode_opl_record(bytes.fromhex("34F2110000FFFE02")),
        decode_opl_record(bytes.fromhex("34F2230000FFFE03")),
    ]
    correlated = correlate_pnn_opl(
        ["smart SHATELmobile+", "smart SHATELmobile", "smart Shatel Mobile"],
        [item for item in opl if item is not None],
    )
    assert [item.network_name for item in correlated] == [
        "smart SHATELmobile+",
        "smart SHATELmobile",
        "smart Shatel Mobile",
    ]


def test_opl_unused_record() -> None:
    assert decode_opl_record(b"\xff" * 8) is None


def test_correlate_preserves_physical_record_numbers() -> None:
    opl = [
        OplEntry(
            record=2,
            mcc="432",
            mnc="11",
            plmn="432-11",
            lac_min="0000",
            lac_max="FFFE",
            pnn_record=2,
        ),
        OplEntry(
            record=4,
            mcc="432",
            mnc="35",
            plmn="432-35",
            lac_min="0000",
            lac_max="FFFE",
            pnn_record=3,
        ),
    ]
    correlated = correlate_pnn_opl(
        ["name-1", "name-2", "name-3"],
        opl,
    )
    assert [entry.record for entry in correlated] == [2, 4]
    assert [entry.network_name for entry in correlated] == ["name-2", "name-3"]


def test_spn_flags_and_text() -> None:
    data = b"\x01" + b"SHATEL mobile".ljust(16, b"\xff")
    info = decode_spn(data)
    assert info.text == "SHATEL mobile"
    assert info.show_in_hplmn is True
    assert info.hide_in_oplmn is False


def test_usim_service_table() -> None:
    table = decode_service_table(b"\x01", "UST")
    assert table.name == "USIM Service Table"
    assert table.entries[0].number == 1
    assert table.entries[0].name == "Local Phone Book"
    assert table.entries[0].available is True
    assert table.entries[1].available is False


def test_ust_service_19_name() -> None:
    raw = bytes([0x00, 0x00, 0x04])
    table = decode_service_table(raw, "UST")
    service = next(entry for entry in table.entries if entry.number == 19)
    assert service.name == "Service Provider Name"
    assert service.available is True


def test_est_enabled_semantics() -> None:
    table = decode_service_table(b"\x01", "EST")
    assert table.entries[0].name == "Fixed Dialling Numbers (FDN)"
    assert table.entries[0].enabled is True
    assert table.entries[0].available is True


def test_ist_names() -> None:
    table = decode_service_table(b"\x01", "IST")
    assert table.entries[0].name == "P-CSCF address"
    assert table.standard == "3GPP TS 31.103"


def test_unknown_service_is_explicit() -> None:
    table = decode_service_table(b"\xff\xff\xff", "EST")
    assert all(entry.enabled for entry in table.entries)
    assert any(entry.unknown for entry in table.entries)


def test_isim_domain_tlv() -> None:
    data = b"\x80\x21" + b"ims.mnc008.mcc432.3gppnetwork.org"
    assert decode_imsi_domain(data) == "ims.mnc008.mcc432.3gppnetwork.org"


def test_isim_domain_bare_text() -> None:
    assert decode_imsi_domain(b"ims.mnc008.mcc432.3gppnetwork.org") == (
        "ims.mnc008.mcc432.3gppnetwork.org"
    )


def test_isim_domain_unconfigured() -> None:
    assert decode_imsi_domain(b"\xff") is None
