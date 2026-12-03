from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict

from sim_analyzer.applications.isim import ISIMAnalyzer
from sim_analyzer.applications.usim import USIMAnalyzer
from sim_analyzer.config import AppConfig
from sim_analyzer.core.atr import parse_atr
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.decoders.plmn import lookup_network
from sim_analyzer.filesystem.browser import FilesystemBrowser
from sim_analyzer.filesystem.discovery import discover_applications
from sim_analyzer.models import (
    AnalysisReport,
    AtrInfo,
    CardInfo,
    FileEntry,
    FileStatus,
    NetworkInfo,
    NetworkName,
    OplEntry,
    PlmnEntry,
    ServiceTable,
    WarningEntry,
)
from sim_analyzer.security.metadata import build_security_metadata

ProgressCallback = Callable[[str, str], None]
LATITUDE_LIMITS = [
    "The currently registered network cannot be determined from a standalone card read.",
    "SCA v1 is strictly read-only: no update, PIN, authentication, or applet operation exists.",
    "Service-table bits indicate card capability/configuration, not network authorization or active VoLTE/VoWiFi/5G.",
    "Files absent from EF.DIR and the standard registry are not brute-forced.",
    "A standard filesystem definition is not evidence that the file exists on this card.",
    "Public subscriber identifiers are redacted by default in reports and logs.",
]


class CardAnalyzer:
    """Orchestrate discovery, bounded reads, decoding, and report assembly."""

    def __init__(self, session: CardSession, config: AppConfig | None = None) -> None:
        self.session = session
        self.config = config or session.config

    def _emit(self, progress: ProgressCallback | None, stage: str, message: str) -> None:
        if progress is not None:
            progress(stage, message)

    def analyze(self, progress: ProgressCallback | None = None) -> AnalysisReport:
        if not self.session.connected:
            self.session.connect()
        reader = self.session.reader_info
        parsed_atr = parse_atr(self.session.atr)
        atr = AtrInfo(**asdict(parsed_atr))
        self._emit(progress, "atr", f"Parsed ATR ({atr.protocol})")

        mf_fcp = self.session.select_file(0x3F00, parse=True)
        card = CardInfo(
            atr=atr.raw,
            protocol=reader.protocol if reader else atr.protocol,
            lifecycle=getattr(mf_fcp, "lifecycle", None),
            uicc_characteristics=getattr(mf_fcp, "uicc_characteristics", None),
            available_memory=getattr(mf_fcp, "available_memory", None),
            mf_fid=getattr(mf_fcp, "file_id", None) or "3F00",
        )

        self._emit(progress, "applications", "Discovering EF.DIR applications")
        applications = discover_applications(self.session)
        card.applications_count = len(applications)
        select_commands = [
            entry.command
            for entry in self.session.apdu_log
            if entry.command.startswith("00A4") or entry.command[2:4] == "A4"
        ]
        if select_commands:
            first_select = select_commands[0]
            card.apdu_class = first_select[:2]
            card.select_control = first_select[4:8]
        self._emit(progress, "filesystem", "Scanning allowlisted public files")
        files = FilesystemBrowser(self.session, max_files=self.config.max_files).scan(applications)
        self._emit(progress, "network", "Correlating PLMN, PNN, and OPL records")
        network = self._build_network(files)
        self._emit(progress, "services", "Decoding service tables")

        services: dict[str, ServiceTable] = {}
        for table_name, path in (
            ("UST", "USIM/EF.UST"),
            ("EST", "USIM/EF.EST"),
            ("IST", "ISIM/EF.IST"),
        ):
            entry = next((item for item in files if item.path == path), None)
            if entry is not None and isinstance(entry.decoded, ServiceTable):
                services[table_name] = entry.decoded
        iccid_entry = next((entry for entry in files if entry.path == "MF/EF.ICCID"), None)
        card.iccid = iccid_entry.decoded if iccid_entry and isinstance(iccid_entry.decoded, str) else None

        warnings: list[WarningEntry] = [
            WarningEntry(category="atr", message=message) for message in atr.warnings
        ]
        errors: list[WarningEntry] = []
        for entry in files:
            for warning in entry.warnings:
                if "FCP parse warning" in warning or "Decode warning" in warning:
                    warnings.append(
                        WarningEntry(category="file", message=warning, detail=entry.path)
                    )
            if entry.status == FileStatus.RESTRICTED:
                errors.append(
                    WarningEntry(
                        category="access",
                        message=f"{entry.path}: {entry.reason or 'access restricted'}",
                    )
                )
        if network.warnings:
            warnings.extend(
                WarningEntry(category="network", message=message) for message in network.warnings
            )

        summary = USIMAnalyzer(files).summary()
        isim = ISIMAnalyzer(files).summary()
        security = build_security_metadata(files, applications)
        self._emit(progress, "security", "Summarizing read-only security metadata")
        report = AnalysisReport(
            redacted=self.config.redact,
            reader=reader,
            card=card,
            atr=atr,
            applications=applications,
            files=files,
            network=network,
            services=services,
            security=security,
            apdu_log=self.session.apdu_log[:500],
            warnings=warnings,
            errors=errors,
            limitations=list(LATITUDE_LIMITS),
            metadata={
                "usim": summary,
                "isim": isim,
                "file_status_counts": _status_counts(files),
                "discovery_sources": sorted({app.source for app in applications}),
            },
        )
        self._emit(progress, "complete", "Analysis complete")
        return report

    def _build_network(self, files: list[FileEntry]) -> NetworkInfo:
        network = NetworkInfo()
        by_path = {entry.path: entry for entry in files}
        spn = by_path.get("USIM/EF.SPN")
        if spn and isinstance(spn.decoded, str):
            network.spn = spn.decoded
            network.display_condition = "see EF.SPN flags and EF.OPL"
        pnn_entry = by_path.get("USIM/EF.PNN")
        if pnn_entry and isinstance(pnn_entry.decoded, list):
            network.pnn = [
                NetworkName(record=index, text=name, raw="")
                for index, name in enumerate(pnn_entry.decoded, start=1)
                if name is not None
            ]
        opl_entry = by_path.get("USIM/EF.OPL")
        if opl_entry and isinstance(opl_entry.decoded, list):
            network.opl = [item for item in opl_entry.decoded if isinstance(item, OplEntry)]
        spdi_entry = by_path.get("USIM/EF.SPDI")
        if spdi_entry and isinstance(spdi_entry.decoded, list):
            network.spdi = [item for item in spdi_entry.decoded if isinstance(item, PlmnEntry)]
        for attribute, path, flag in (
            ("plmn", "USIM/EF.PLMNwAcT", "preferred"),
            ("hplmn", "USIM/EF.HPLMNwAcT", "home"),
            ("oplmn", "USIM/EF.OPLMNwAcT", "preferred"),
            ("ehplmn", "USIM/EF.EHPLMN", "equivalent_home"),
        ):
            entry = by_path.get(path)
            values = entry.decoded if entry and isinstance(entry.decoded, list) else []
            filtered = [item for item in values if isinstance(item, PlmnEntry)]
            for item in filtered:
                setattr(item, flag, True)
            setattr(network, attribute, filtered)
        if network.ehplmn:
            network.home_operator = lookup_network(
                network.ehplmn[0].mcc, network.ehplmn[0].mnc
            )
        if network.opl and network.pnn:
            for opl_item in network.opl:
                if opl_item.pnn_record:
                    match = next(
                        (name for name in network.pnn if name.record == opl_item.pnn_record), None
                    )
                    if match is not None and opl_item.network_name is None:
                        opl_item.network_name = match.text
        return network


def _status_counts(files: list[FileEntry]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in files:
        counts[entry.status.value] = counts.get(entry.status.value, 0) + 1
    return counts
