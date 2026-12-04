from __future__ import annotations

from tests.mocks.mock_backend import ISD_AID, ISIM_AID, USIM_AID, MockCardBackend

from sim_analyzer.core.card_session import CardSession
from sim_analyzer.filesystem.browser import FilesystemBrowser, build_tree
from sim_analyzer.filesystem.discovery import discover_applications, parse_ef_dir_record
from sim_analyzer.filesystem.models import FileDefinition
from sim_analyzer.filesystem.registry import get_definition, registry_for
from sim_analyzer.models import AppKind, FileStatus, FileStructure
from sim_analyzer.testing.mock_backend import _fcp, _opl_record


def test_registry_covers_required_public_files() -> None:
    mf = {item.name for item in registry_for("MF")}
    usim = {item.name for item in registry_for("USIM")}
    isim = {item.name for item in registry_for("ISIM")}
    assert {"EF.ICCID", "EF.DIR", "EF.PL", "EF.UMPC"} <= mf
    assert {
        "EF.SPN",
        "EF.AD",
        "EF.LI",
        "EF.UST",
        "EF.EST",
        "EF.PNN",
        "EF.OPL",
        "EF.SPDI",
        "EF.PLMNwAcT",
        "EF.HPLMNwAcT",
        "EF.OPLMNwAcT",
        "EF.EHPLMN",
        "EF.EHPLMNPI",
    } <= usim
    assert {"EF.IST", "EF.DOMAIN", "EF.P-CSCF"} <= isim


def test_registry_paths_are_unique() -> None:
    paths = [item.path for app in ("MF", "USIM", "ISIM") for item in registry_for(app)]
    assert len(paths) == len(set(paths))


def test_lookup_definition() -> None:
    definition = get_definition("USIM", "EF.SPN")
    assert definition is not None
    assert definition.fid == 0x6F46
    assert definition.structure == FileStructure.TRANSPARENT


def test_parse_ef_dir_record() -> None:
    aid = bytes.fromhex(USIM_AID)
    record = b"\x61" + bytes([len(aid) + 2]) + b"\x4F" + bytes([len(aid)]) + aid
    parsed = parse_ef_dir_record(record)
    assert parsed is not None
    assert parsed.aid == USIM_AID
    assert parsed.name == "USIM"


def test_parse_ef_dir_record_with_label() -> None:
    aid = bytes.fromhex(ISIM_AID)
    label = b"IMS"
    value = b"\x4F" + bytes([len(aid)]) + aid + b"\x50" + bytes([len(label)]) + label
    record = b"\x61" + bytes([len(value)]) + value
    parsed = parse_ef_dir_record(record)
    assert parsed is not None
    assert parsed.name == "ISIM"
    assert parsed.label == "IMS"


def test_parse_unused_ef_dir_record() -> None:
    assert parse_ef_dir_record(b"\xff" * 20) is None


def make_session() -> CardSession:
    session = CardSession(MockCardBackend())
    session.connect()
    return session


def test_discover_applications_from_ef_dir() -> None:
    session = make_session()
    applications = discover_applications(session)
    aids = {app.aid for app in applications if app.aid}
    assert USIM_AID in aids
    assert ISIM_AID in aids
    assert ISD_AID in aids
    assert any(app.kind == AppKind.USIM for app in applications)
    assert any(app.kind == AppKind.ISIM for app in applications)


def test_discover_falls_back_to_known_aids_when_dir_unreadable() -> None:
    backend = MockCardBackend()
    backend.files["MF"][0x2F00].restricted = True
    session = CardSession(backend)
    session.connect()
    applications = discover_applications(session)
    aids = {app.aid for app in applications if app.aid}
    assert USIM_AID in aids
    assert ISIM_AID in aids


def test_browser_scans_and_reads_public_files() -> None:
    session = make_session()
    browser = FilesystemBrowser(session)
    entries = browser.scan()
    by_path = {entry.path: entry for entry in entries}
    assert by_path["MF/EF.ICCID"].status == FileStatus.READABLE
    assert by_path["MF/EF.ICCID"].decoded is not None
    assert by_path["USIM/EF.SPN"].status == FileStatus.READABLE
    assert by_path["USIM/EF.SPN"].decoded == "SHATEL mobile"
    assert by_path["USIM/EF.UST"].status == FileStatus.READABLE
    assert by_path["USIM/EF.UST"].size == 10
    assert by_path["USIM/EF.PNN"].record_count == 10
    assert len(by_path["USIM/EF.PNN"].records) == 10
    assert by_path["ISIM/EF.DOMAIN"].decoded == "ims.mnc008.mcc432.3gppnetwork.org"
    assert by_path["ISIM/EF.P-CSCF"].decoded == []


def test_short_transparent_read_is_partial_not_readable() -> None:
    backend = MockCardBackend()
    backend.files["MF"][0x2FE2].fcp = _fcp(0x2FE2, size=20)
    session = CardSession(backend)
    session.connect()
    browser = FilesystemBrowser(session)
    entry = browser.inspect(get_definition("MF", "EF.ICCID"))  # type: ignore[arg-type]
    assert entry.status == FileStatus.CONFIRMED
    assert entry.partial is True
    assert entry.readable is False
    assert entry.warnings


def test_missing_records_are_partial_not_readable() -> None:
    backend = MockCardBackend()
    backend.files["USIM"][0x6FC6].records = backend.files["USIM"][0x6FC6].records[:2]
    session = CardSession(backend)
    session.connect()
    session.select_application(USIM_AID)
    browser = FilesystemBrowser(session)
    entry = browser.inspect(
        get_definition("USIM", "EF.OPL"),  # type: ignore[arg-type]
    )
    assert entry.status == FileStatus.CONFIRMED
    assert entry.partial is True
    assert entry.readable is False


def test_browser_reports_not_found_separately() -> None:
    session = make_session()
    missing = FileDefinition(
        name="EF.MISSING",
        fid=0x6F99,
        app="USIM",
        structure=FileStructure.TRANSPARENT,
        decoder=None,
    )
    browser = FilesystemBrowser(session)
    entry = browser.inspect(missing)
    assert entry.status == FileStatus.NOT_FOUND
    assert entry.readable is False


def test_browser_reports_restricted_separately() -> None:
    backend = MockCardBackend()
    backend.files["USIM"][0x6F46].restricted = True
    session = CardSession(backend)
    session.connect()
    browser = FilesystemBrowser(session)
    applications = discover_applications(session)
    entry = browser.inspect(get_definition("USIM", "EF.SPN"), applications=applications)  # type: ignore[arg-type]
    assert entry.status == FileStatus.RESTRICTED
    assert entry.readable is False


def test_model_only_entries_are_available_without_card_reads() -> None:
    model = FilesystemBrowser(None).model_entries()  # type: ignore[arg-type]
    assert model
    assert all(entry.status == FileStatus.MODEL_ONLY for entry in model)
    assert all(entry.readable is None for entry in model)


def test_tree_groups_paths() -> None:
    session = make_session()
    entries = FilesystemBrowser(session).scan()
    roots = build_tree(entries)
    assert {node.name for node in roots} >= {"MF", "USIM", "ISIM"}
    usim = next(node for node in roots if node.name == "USIM")
    assert any(child.name == "EF.SPN" for child in usim.children)


def test_blank_opl_record_keeps_physical_record_numbers() -> None:
    backend = MockCardBackend()
    backend.files["USIM"][0x6FC6].records[0] = b"\xFF" * 8
    backend.files["USIM"][0x6FC6].records[1] = _opl_record("432", "11", 2)
    session = CardSession(backend)
    session.connect()
    entries = FilesystemBrowser(session).scan()
    opl_entry = next(entry for entry in entries if entry.path == "USIM/EF.OPL")
    assert [entry.record for entry in opl_entry.decoded] == [2, 3]
    assert opl_entry.records[0].decoded is None
    assert opl_entry.records[1].decoded is not None
    assert opl_entry.decoded[0].network_name == "smart SHATELmobile"


def test_browser_does_not_bruteforce() -> None:
    backend = MockCardBackend()
    session = CardSession(backend)
    session.connect()
    browser = FilesystemBrowser(session)
    browser.scan()
    selected_fids = [
        apdu.command[10:14]
        for apdu in session.apdu_log
        if apdu.command.startswith("00A40004")
    ]
    known = {f"{item.fid:04X}" for app in ("MF", "USIM", "ISIM") for item in registry_for(app)}
    assert set(selected_fids) <= known | {"3F00"}
