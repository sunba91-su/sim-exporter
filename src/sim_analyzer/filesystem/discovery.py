from __future__ import annotations

import contextlib

from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.fcp import parse_fcp
from sim_analyzer.core.tlv import find_tlv, parse_tlv
from sim_analyzer.exceptions import MalformedDataError, SCAError
from sim_analyzer.filesystem.models import EfDirEntry
from sim_analyzer.models import AppKind, ApplicationInfo

USIM_AID = "A0000000871002FFFFFFFF8907090000"
ISIM_AID = "A0000000871004FFFFFFFF8907090000"
ISD_AID = "A000000003000000"

KNOWN_APPLICATIONS: dict[str, tuple[str, AppKind]] = {
    USIM_AID: ("USIM", AppKind.USIM),
    ISIM_AID: ("ISIM", AppKind.ISIM),
    ISD_AID: ("Issuer Security Domain", AppKind.ISD),
}


def application_identity(aid: str) -> tuple[str, AppKind]:
    return KNOWN_APPLICATIONS.get(aid.upper(), ("Unknown Application", AppKind.UNKNOWN))


def app_key(application: ApplicationInfo) -> str:
    return {
        AppKind.UICC: "MF",
        AppKind.USIM: "USIM",
        AppKind.ISIM: "ISIM",
        AppKind.ISD: "ISD",
    }.get(application.kind, "UNKNOWN")


def parse_ef_dir_record(record: bytes | bytearray) -> EfDirEntry | None:
    raw = bytes(record)
    if not raw or all(byte == 0xFF for byte in raw):
        return None
    try:
        tlvs = parse_tlv(raw, strict=False)
        aid_tlv = find_tlv(tlvs, 0x4F)
    except MalformedDataError:
        return None
    if aid_tlv is None or len(aid_tlv.value) < 5:
        return None
    aid = aid_tlv.value.hex().upper()
    name, _kind = application_identity(aid)
    label_tlv = find_tlv(tlvs, 0x50, recursive=True)
    label = None
    if label_tlv is not None:
        label = label_tlv.value.decode("utf-8", errors="replace").strip() or None
    return EfDirEntry(aid=aid, name=name, label=label)


def _read_ef_dir(session: CardSession) -> list[EfDirEntry]:
    response = session.select_file(0x2F00)
    if not response.is_success:
        return []
    fcp = parse_fcp(response.data) if response.data else None
    records: list[EfDirEntry] = []
    count = fcp.record_count if fcp and fcp.record_count else None
    upper = count or 32
    for number in range(1, upper + 1):
        record = session.read_record(number, 0x100)
        if record.status_word in (0x6A83, 0x6A82):
            break
        if not record.is_success:
            break
        if not record.data:
            continue
        parsed = parse_ef_dir_record(record.data)
        if parsed is not None:
            records.append(parsed)
    return records


def _application_from_aid(
    session: CardSession, aid: str, source: str, label: str | None = None
) -> ApplicationInfo | None:
    name, kind = application_identity(aid)
    response = session.select_application(aid)
    if not response.is_success:
        return None
    fcp = None
    if response.data:
        try:
            fcp = parse_fcp(response.data)
        except MalformedDataError:
            fcp = None
    return ApplicationInfo(
        name=label or name,
        aid=aid,
        kind=kind,
        file_id=fcp.file_id if fcp else None,
        lifecycle=fcp.lifecycle if fcp else None,
        source=source,
        selected=True,
        fcp=fcp,
    )


def discover_applications(session: CardSession) -> list[ApplicationInfo]:
    """Discover applications via MF/EF.DIR, then known standard AIDs only."""

    applications: list[ApplicationInfo] = []
    try:
        mf_response = session.select_file(0x3F00)
        if mf_response.is_success:
            mf_fcp = parse_fcp(mf_response.data) if mf_response.data else None
            applications.append(
                ApplicationInfo(
                    name="UICC",
                    kind=AppKind.UICC,
                    file_id=mf_fcp.file_id if mf_fcp else "3F00",
                    lifecycle=mf_fcp.lifecycle if mf_fcp else None,
                    source="MF",
                    selected=True,
                    fcp=mf_fcp,
                )
            )
        entries = _read_ef_dir(session)
    except SCAError:
        entries = []
    seen: set[str] = set()
    for entry in entries:
        if entry.aid in seen:
            continue
        seen.add(entry.aid)
        app = _application_from_aid(session, entry.aid, "EF.DIR", entry.label or entry.name)
        if app is not None:
            applications.append(app)

    if not entries:
        for aid in (USIM_AID, ISIM_AID, ISD_AID):
            app = _application_from_aid(session, aid, "known-AID probe")
            if app is not None:
                applications.append(app)

    with contextlib.suppress(SCAError):
        session.select_file(0x3F00)
    return applications
