from __future__ import annotations

import pytest

from sim_analyzer.crud.encoders import (
    encode_decoded,
    encode_domain,
    encode_opl,
    encode_pnn,
    encode_service_table,
    payload_for_editor,
)
from sim_analyzer.decoders.services import decode_service_table
from sim_analyzer.filesystem.models import FileDefinition
from sim_analyzer.models import FileStructure, OplEntry, PlmnEntry


def test_encode_decoded_more_targets() -> None:
    opl = FileDefinition("EF.OPL", 0x6FC6, "USIM", FileStructure.LINEAR_FIXED, "opl")
    raw = encode_decoded(
        opl,
        [
            {
                "mcc": "432",
                "mnc": "20",
                "lac_min": "0000",
                "lac_max": "FFFE",
                "pnn_record": 1,
            }
        ],
    )
    assert isinstance(raw, list)

    spdi = FileDefinition("EF.SPDI", 0x6FCD, "USIM", FileStructure.TRANSPARENT, "spdi")
    assert isinstance(encode_decoded(spdi, ["432-20"]), bytes)

    plmn = FileDefinition("EF.EHPLMN", 0x6F7B, "USIM", FileStructure.LINEAR_FIXED, "plmn")
    assert isinstance(encode_decoded(plmn, ["432-20"]), bytes)

    domain = FileDefinition(
        "EF.DOMAIN", 0x6F03, "ISIM", FileStructure.TRANSPARENT, "domain"
    )
    assert isinstance(encode_decoded(domain, "ims.example"), bytes)

    language = FileDefinition(
        "EF.LI", 0x6F05, "USIM", FileStructure.TRANSPARENT, "language"
    )
    assert encode_decoded(language, ["en", "fa"]) == b"enfa"

    raw = FileDefinition("EF.X", 0x6F99, "USIM", FileStructure.TRANSPARENT)
    assert encode_decoded(raw, {"raw_hex": "AABB"}) == b"\xaa\xbb"
    assert encode_decoded(raw, "AABB") == b"\xaa\xbb"


def test_decoded_errors() -> None:
    with pytest.raises(ValueError):
        encode_service_table([0], 1)
    with pytest.raises(ValueError):
        encode_pnn(["x" * 100], record_length=8)
    with pytest.raises(ValueError):
        encode_opl(
            [{"mcc": "432", "mnc": "20", "lac_min": "00", "lac_max": "FFFE"}]
        )
    with pytest.raises(ValueError):
        encode_domain("x" * 300)
    with pytest.raises(ValueError):
        encode_decoded(
            FileDefinition("EF.X", 0x6F99, "USIM", FileStructure.TRANSPARENT, "unknown"),
            1,
        )


def test_payload_for_editor_paths() -> None:
    table = decode_service_table(b"\x01", "UST")
    definition = FileDefinition(
        "EF.UST", 0x6F38, "USIM", FileStructure.TRANSPARENT, "ust", size=8
    )
    payload = payload_for_editor(definition, table)
    assert payload["enabled"] == [1]

    opl = FileDefinition("EF.OPL", 0x6FC6, "USIM", FileStructure.LINEAR_FIXED, "opl")
    entry = OplEntry(
        record=1,
        mcc="432",
        mnc="20",
        plmn="432-20",
        lac_min="0000",
        lac_max="FFFE",
        pnn_record=1,
    )
    assert payload_for_editor(opl, [entry])[0]["plmn"] == "432-20"

    plmn = PlmnEntry(mcc="432", mnc="20", plmn="432-20")
    assert payload_for_editor(
        FileDefinition("EF.PLMN", 0x6F60, "USIM", FileStructure.LINEAR_FIXED, "plmn"),
        [plmn],
    )[0]["plmn"] == "432-20"


def test_spn_flags_are_encoded() -> None:
    definition = FileDefinition(
        "EF.SPN", 0x6F46, "USIM", FileStructure.TRANSPARENT, "spn", size=17
    )
    raw = encode_decoded(definition, {"text": "Lab", "show_in_hplmn": False})
    assert raw[0] & 0x01 == 0
