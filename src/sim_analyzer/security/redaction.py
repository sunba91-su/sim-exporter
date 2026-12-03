from __future__ import annotations

import hashlib
from typing import Any

from pydantic import BaseModel

from sim_analyzer.models import AnalysisReport, ApduLogEntry, FileEntry

SENSITIVE_KEYS = {
    "iccid",
    "imsi",
    "msisdn",
    "impi",
    "impu",
    "supi",
    "guti",
    "tmsi",
    "p-tmsi",
    "milenage",
    "ki",
    "opc",
    "op",
}
REDACTED_RESPONSE = "<redacted by default; use --no-redact for local analysis>"


def mask_identifier(value: str) -> str:
    value = value.strip()
    if len(value) <= 4:
        return "*" * len(value)
    if len(value) <= 8:
        keep = 1
        return value[:keep] + "*" * (len(value) - keep - 1) + value[-1:]
    return value[:2] + "*" * (len(value) - 6) + value[-4:]


def stable_fingerprint(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


class Redactor:
    def __init__(self, *, redact: bool = True) -> None:
        self.redact_enabled = redact

    def redact(self, value: Any) -> Any:
        if not self.redact_enabled:
            return value
        if isinstance(value, dict):
            return {
                key: (
                    mask_identifier(str(item))
                    if str(key).lower() in SENSITIVE_KEYS and isinstance(item, (str, int))
                    else self.redact(item)
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        if isinstance(value, tuple):
            return tuple(self.redact(item) for item in value)
        return value

    def redact_entry(self, entry: FileEntry) -> FileEntry:
        copy = entry.model_copy(deep=True)
        if copy.name == "EF.ICCID":
            if copy.raw:
                copy.raw = mask_identifier(copy.raw)
            if copy.decoded is not None:
                copy.decoded = mask_identifier(str(copy.decoded))
            for record in copy.records:
                record.raw = mask_identifier(record.raw)
                if record.decoded is not None:
                    record.decoded = mask_identifier(str(record.decoded))
        return copy

    def redact_apdu(self, entry: ApduLogEntry) -> ApduLogEntry:
        return entry.model_copy(
            update={
                "response": REDACTED_RESPONSE if entry.response else "",
            }
        )

    def redact_report(self, report: AnalysisReport) -> AnalysisReport:
        if not self.redact_enabled:
            return report.model_copy(update={"redacted": False}, deep=True)
        copy = report.model_copy(deep=True)
        copy.redacted = True
        if copy.card.iccid:
            copy.card.iccid = mask_identifier(copy.card.iccid)
        if copy.card.imsi:
            copy.card.imsi = mask_identifier(copy.card.imsi)
        copy.files = [self.redact_entry(entry) for entry in copy.files]
        copy.apdu_log = [self.redact_apdu(entry) for entry in copy.apdu_log]
        copy.metadata = self.redact(copy.metadata)
        return copy
