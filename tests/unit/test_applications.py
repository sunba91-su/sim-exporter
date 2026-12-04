from __future__ import annotations

import pytest
from tests.mocks.mock_backend import ISIM_AID, USIM_AID, MockCardBackend

from sim_analyzer.applications.analyzer import CardAnalyzer
from sim_analyzer.applications.isim import ISIMAnalyzer
from sim_analyzer.applications.usim import USIMAnalyzer
from sim_analyzer.config import AppConfig
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.exceptions import NoReaderError
from sim_analyzer.models import FileStatus


def make_analyzer(**kwargs: object) -> tuple[CardAnalyzer, CardSession]:
    backend = MockCardBackend(**kwargs)  # type: ignore[arg-type]
    session = CardSession(backend, AppConfig())
    session.connect()
    return CardAnalyzer(session), session


def test_complete_analysis_snapshot() -> None:
    analyzer, _session_instance = make_analyzer()
    report = analyzer.analyze()
    assert report.atr is not None
    assert report.atr.protocol == "T=0"
    assert report.reader is not None
    assert report.card.available_memory == 237208
    assert report.card.uicc_characteristics == "71"
    assert report.card.lifecycle == "operational_activated"
    assert report.card.applications_count >= 3
    assert report.card.apdu_class == "00"
    assert report.card.select_control == "0004"
    assert {app.aid for app in report.applications if app.aid} >= {USIM_AID, ISIM_AID}
    assert report.apdu_log
    assert all(entry.policy for entry in report.apdu_log)


def test_network_analysis_from_real_fixtures() -> None:
    analyzer, _ = make_analyzer()
    report = analyzer.analyze()
    network = report.network
    assert network.spn == "SHATEL mobile"
    assert [item.plmn for item in network.spdi] == ["432-08", "432-20", "432-01"]
    assert [item.network_name for item in network.opl[:3]] == [
        "smart SHATELmobile+",
        "smart SHATELmobile",
        "smart Shatel Mobile",
    ]
    assert network.ehplmn[0].plmn == "432-20"
    assert network.hplmn == []
    assert network.plmn == []
    assert network.oplmn == []
    assert network.registered_network_claim == "not_available_from_card_only"


def test_services_are_decoded() -> None:
    analyzer, _ = make_analyzer()
    report = analyzer.analyze()
    assert "UST" in report.services
    assert "EST" in report.services
    assert "IST" in report.services
    assert report.services["UST"].entries[0].name == "Local Phone Book"
    assert report.services["EST"].entries[0].name == "Fixed Dialling Numbers (FDN)"
    assert report.services["IST"].entries[0].name == "P-CSCF address"


def test_files_are_physically_verified_not_just_model() -> None:
    analyzer, _ = make_analyzer()
    report = analyzer.analyze()
    by_path = {entry.path: entry for entry in report.files}
    assert by_path["MF/EF.ICCID"].status == FileStatus.READABLE
    assert by_path["USIM/EF.SPN"].status == FileStatus.READABLE
    assert by_path["USIM/EF.EHPLMN"].status == FileStatus.READABLE


def test_restricted_file_is_isolated_and_reported() -> None:
    backend = MockCardBackend()
    backend.files["USIM"][0x6F46].restricted = True
    session = CardSession(backend)
    session.connect()
    report = CardAnalyzer(session).analyze()
    by_path = {entry.path: entry for entry in report.files}
    assert by_path["USIM/EF.SPN"].status == FileStatus.RESTRICTED
    assert any("SPN" in error.message or "security" in error.message.lower() for error in report.errors)
    assert by_path["USIM/EF.UST"].status == FileStatus.READABLE


def test_progress_callback_is_called() -> None:
    analyzer, _ = make_analyzer()
    events: list[tuple[str, str]] = []
    analyzer.analyze(progress=lambda stage, message: events.append((stage, message)))
    stages = [stage for stage, _ in events]
    assert "atr" in stages
    assert "applications" in stages
    assert "filesystem" in stages
    assert "network" in stages
    assert "services" in stages


def test_analyzer_connects_when_needed() -> None:
    session = CardSession(MockCardBackend())
    report = CardAnalyzer(session).analyze()
    assert report.files
    assert session.connected


def test_no_reader_error_is_typed() -> None:
    session = CardSession(MockCardBackend(readers=[]))
    with pytest.raises(NoReaderError):
        CardAnalyzer(session).analyze()


def test_no_secret_files_are_selected() -> None:
    analyzer, session = make_analyzer()
    analyzer.analyze()
    selected = [
        entry.command[10:14]
        for entry in session.apdu_log
        if entry.command.startswith("00A40004")
    ]
    forbidden = {
        "6F08",  # Keys
        "6F20",  # Kc
        "6F52",  # KcGPRS
        "6F78",  # ADN? not secret, but not in allowlist
        "6F7E",  # LOCI (location)
        "6F02",  # IMPI (private identity)
        "6F04",  # IMPU (public identity; not required for v1)
    }
    assert not (set(selected) & forbidden)


def test_application_summarizers() -> None:
    analyzer, _ = make_analyzer()
    report = analyzer.analyze()
    usim = USIMAnalyzer(report.files).summary()
    isim = ISIMAnalyzer(report.files).summary()
    assert usim["spn"] == "SHATEL mobile"
    assert usim["service_tables"] >= {"UST"}
    assert isim["domain"] == "ims.mnc008.mcc432.3gppnetwork.org"


def test_limitations_are_explicit() -> None:
    analyzer, _ = make_analyzer()
    report = analyzer.analyze()
    assert any("registered network" in item.lower() for item in report.limitations)
    assert any("read-only" in item.lower() for item in report.limitations)
