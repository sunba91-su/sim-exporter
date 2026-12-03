from __future__ import annotations

import hashlib
from typing import Any

from pydantic import BaseModel

from sim_analyzer.models import AnalysisReport, ApduLogEntry, FileEntry

SENSITIVE_FILE_NAMES = {
    "EF.ICCID",
    "EF.IMSI",
    "EF.MSISDN",
    "EF.IMPI",
    "EF.IMPU",
    "EF.Ki",
    "EF.Kc",
    "EF.KcGPRS",
    "EF.Keys",
}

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
REDACTED_RESPONSE = "<redacted by default: ********************************>"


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
        if isinstance(value, BaseModel):
            updates: dict[str, Any] = {}
            for name in type(value).model_fields:
                item = getattr(value, name)
                if name.lower() in SENSITIVE_KEYS and isinstance(item, (str, int)):
                    updates[name] = mask_identifier(str(item))
                else:
                    updates[name] = self.redact(item)
            return value.model_copy(update=updates, deep=True)
        return value

    def redact_entry(self, entry: FileEntry) -> FileEntry:
        copy = entry.model_copy(deep=True)
        sensitive_file = copy.name in SENSITIVE_FILE_NAMES
        if sensitive_file:
            if copy.raw:
                copy.raw = mask_identifier(copy.raw)
            if copy.decoded is not None:
                copy.decoded = mask_identifier(str(copy.decoded))
            for record in copy.records:
                record.raw = mask_identifier(record.raw)
                if record.decoded is not None:
                    record.decoded = mask_identifier(str(record.decoded))
        for field in copy.fields:
            if field.name.lower() in SENSITIVE_KEYS and field.value is not None:
                field.value = mask_identifier(str(field.value))
            else:
                field.value = self.redact(field.value)
        if not sensitive_file:
            copy.decoded = self.redact(copy.decoded)
            for record in copy.records:
                record.decoded = self.redact(record.decoded)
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
            copy.card = self.redact(copy.card)
        copy.files = [self.redact_entry(entry) for entry in copy.files]
        copy.network = self.redact(copy.network)
        copy.applications = self.redact(copy.applications)
        copy.services = self.redact(copy.services)
        copy.security = self.redact(copy.security)
        copy.warnings = self.redact(copy.warnings)
        copy.errors = self.redact(copy.errors)
        copy.apdu_log = [self.redact_apdu(entry) for entry in copy.apdu_log]
        copy.metadata = self.redact(copy.metadata)
        return copy
