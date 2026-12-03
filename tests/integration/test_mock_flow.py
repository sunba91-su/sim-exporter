from __future__ import annotations

from tests.mocks.mock_backend import ISIM_AID, USIM_AID, MockCardBackend

from sim_analyzer.core.card_session import CardSession


def test_mock_t0_round_trip_reads_usim_public_files() -> None:
    backend = MockCardBackend()
    session = CardSession(backend)
    info = session.connect(protocol="T=0")
    assert info.protocol == "T=0"
    assert session.atr_hex.replace(" ", "").startswith("3B9F9680")

    mf = session.select_file(0x3F00, parse=True)
    assert mf is not None
    assert mf.file_id == "3F00"

    usim = session.select_application(USIM_AID, parse=True)
    assert usim is not None
    assert usim.file_id == "FF00"

    spn = session.select_file(0x6F46, parse=True)
    assert spn is not None and spn.size == 17
    assert session.read_binary(0, 17).data.startswith(b"\x01SHATEL")

    ust = session.select_file(0x6F38, parse=True)
    assert ust is not None and ust.size == 10
    assert session.read_binary(0, 10).is_success

    isim = session.select_application(ISIM_AID, parse=True)
    assert isim is not None
    session.select_file(0x6F03)
    domain = session.read_binary(0, 0x100)
    assert b"3gppnetwork.org" in domain.data
    session.disconnect()
