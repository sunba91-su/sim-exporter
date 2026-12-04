from __future__ import annotations

from typing import Any

from sim_analyzer.models import FileEntry, FileStatus, ServiceTable


def find_file(entries: list[FileEntry], path: str) -> FileEntry | None:
    return next((entry for entry in entries if entry.path == path), None)


def readable_count(entries: list[FileEntry]) -> int:
    return sum(1 for entry in entries if entry.status == FileStatus.READABLE)


def _service(entries: list[FileEntry], path: str) -> ServiceTable | None:
    entry = find_file(entries, path)
    if entry is None or not isinstance(entry.decoded, ServiceTable):
        return None
    return entry.decoded


class USIMAnalyzer:
    def __init__(self, entries: list[FileEntry]) -> None:
        self.entries = entries

    def summary(self) -> dict[str, Any]:
        spn_entry = find_file(self.entries, "USIM/EF.SPN")
        ics = find_file(self.entries, "USIM/EF.IST")
        tables: list[str] = []
        if _service(self.entries, "USIM/EF.UST") is not None:
            tables.append("UST")
        if _service(self.entries, "USIM/EF.EST") is not None:
            tables.append("EST")
        pnn_entry = find_file(self.entries, "USIM/EF.PNN")
        populated = 0
        if pnn_entry is not None and isinstance(pnn_entry.decoded, list):
            populated = sum(1 for name in pnn_entry.decoded if name)
        return {
            "spn": spn_entry.decoded if spn_entry else None,
            "service_tables": set(tables),
            "pnn_populated": populated,
            "isim_present": ics is not None,
            "readable_files": readable_count(
                [entry for entry in self.entries if entry.app == "USIM"]
            ),
        }


class ISIMAnalyzer:
    def __init__(self, entries: list[FileEntry]) -> None:
        self.entries = entries

    def summary(self) -> dict[str, Any]:
        domain = find_file(self.entries, "ISIM/EF.DOMAIN")
        pcscf = find_file(self.entries, "ISIM/EF.P-CSCF")
        return {
            "domain": domain.decoded if domain else None,
            "pcscf_configured": bool(pcscf and pcscf.decoded),
            "readable_files": readable_count(
                [entry for entry in self.entries if entry.app == "ISIM"]
            ),
        }


class UICCAnalyzer:
    def __init__(self, entries: list[FileEntry]) -> None:
        self.entries = entries

    def summary(self) -> dict[str, Any]:
        iccid = find_file(self.entries, "MF/EF.ICCID")
        return {
            "iccid": iccid.decoded if iccid else None,
            "readable_files": readable_count([entry for entry in self.entries if entry.app == "MF"]),
        }


class SIMAnalyzer:
    """SIM-specific helper for optional legacy EF.SST data."""

    def __init__(self, entries: list[FileEntry]) -> None:
        self.entries = entries

    def summary(self) -> dict[str, Any]:
        sst = find_file(self.entries, "MF/EF.SST")
        return {"sst": sst.decoded if sst else None}
