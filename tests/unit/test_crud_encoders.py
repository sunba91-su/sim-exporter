from __future__ import annotations

from sim_analyzer.crud.encoders import (
    encode_decoded,
    encode_domain,
    encode_ehplmn,
    encode_language,
    encode_opl,
    encode_plmn_act,
    encode_pnn,
    encode_service_table,
    encode_spdi,
    encode_spn,
)
from sim_analyzer.decoders.network import (
    decode_imsi_domain,
    decode_opl_record,
    decode_pnn_record,
    decode_spdi,
    decode_spn,
)
from sim_analyzer.decoders.plmn import decode_plmn, decode_xplmn_act
from sim_analyzer.decoders.services import decode_service_table
from sim_analyzer.filesystem.models import FileDefinition
from sim_analyzer.models import FileStructure


def test_spn_round_trip() -> None:
    raw = encode_spn("SHATEL mobile", show_in_hplmn=True, hide_in_oplmn=False)
    assert len(raw) == 17
    assert decode_spn(raw).text == "SHATEL mobile"


def test_service_table_round_trip() -> None:
    raw = encode_service_table([1, 19], 8)
    table = decode_service_table(raw, "UST")
    assert table.entries[0].available is True
    assert table.entries[18].available is True
    assert table.entries[1].available is False


def test_plmn_act_round_trip() -> None:
    raw = encode_plmn_act(
        [{"mcc": "432", "mnc": "20", "access_technologies": ["UTRAN"]}]
    )
    decoded = decode_xplmn_act(raw[0])
    assert decoded.plmn == "432-20"
    assert "UTRAN" in decoded.access_technologies


def test_ehplmn_round_trip() -> None:
    raw = encode_ehplmn(["432-20"])
    assert decode_plmn(raw).plmn == "432-20"


def test_spdi_round_trip() -> None:
    raw = encode_spdi(["432-08", "432-20", "432-01"])
    assert [entry.plmn for entry in decode_spdi(raw)] == ["432-08", "432-20", "432-01"]


def test_pnn_round_trip() -> None:
    records = encode_pnn(["smart SHATELmobile+", None], record_length=48)
    assert len(records) == 2
    assert decode_pnn_record(records[0]) == "smart SHATELmobile+"
    assert decode_pnn_record(records[1]) is None


def test_opl_round_trip() -> None:
    records = encode_opl(
        [
            {
                "mcc": "432",
                "mnc": "20",
                "lac_min": "0000",
                "lac_max": "FFFE",
                "pnn_record": 1,
            }
        ]
    )
    decoded = decode_opl_record(records[0])
    assert decoded is not None
    assert decoded.plmn == "432-20"
    assert decoded.pnn_record == 1


def test_language_and_domain_round_trip() -> None:
    assert encode_language(["en", "fa"]) == b"enfa"
    assert decode_imsi_domain(encode_domain("ims.mnc008.mcc432.3gppnetwork.org")) == (
        "ims.mnc008.mcc432.3gppnetwork.org"
    )


def test_encode_decoded_dispatch_spn() -> None:
    definition = FileDefinition(
        "EF.SPN",
        0x6F46,
        "USIM",
        FileStructure.TRANSPARENT,
        "spn",
        size=17,
    )
    raw = encode_decoded(definition, {"text": "Lab Net", "show_in_hplmn": True})
    assert isinstance(raw, bytes)
    assert decode_spn(raw).text == "Lab Net"


def test_encode_decoded_dispatch_pnn() -> None:
    definition = FileDefinition(
        "EF.PNN",
        0x6FC5,
        "USIM",
        FileStructure.LINEAR_FIXED,
        "pnn",
        record_length=48,
    )
    raw = encode_decoded(definition, ["Lab Net", None])
    assert isinstance(raw, list)
    assert decode_pnn_record(raw[0]) == "Lab Net"
