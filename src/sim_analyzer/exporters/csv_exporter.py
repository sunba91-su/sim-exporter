from __future__ import annotations

import csv
import io

from sim_analyzer.exporters.base import sanitized
from sim_analyzer.models import AnalysisReport


def _value(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, dict)):
        return str(value)
    return str(value)


def _safe(value: object) -> str:
    text = _value(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


class _SafeWriter:
    def __init__(self, buffer: io.StringIO) -> None:
        self._writer = csv.writer(buffer, lineterminator="\n")

    def writerow(self, row: list[object]) -> None:
        self._writer.writerow([_safe(item) for item in row])


def to_csv(report: AnalysisReport, *, redact: bool = True) -> str:
    data = sanitized(report, redact)
    buffer = io.StringIO()
    writer = _SafeWriter(buffer)
    writer.writerow(["section", "path", "field", "value"])
    writer.writerow(["report", "", "schema_version", data.schema_version])
    writer.writerow(["report", "", "generated_at", _value(data.generated_at)])
    writer.writerow(["report", "", "app_version", data.app_version])
    writer.writerow(["report", "", "read_only", data.read_only])
    if data.reader:
        writer.writerow(["reader", "", "name", data.reader.name])
        writer.writerow(["reader", "", "protocol", _value(data.reader.protocol)])
        writer.writerow(["reader", "", "usb", f"{data.reader.usb_vid}:{data.reader.usb_pid}"])
    writer.writerow(["card", "", "iccid", _value(data.card.iccid)])
    writer.writerow(["card", "", "lifecycle", _value(data.card.lifecycle)])
    writer.writerow(["card", "", "available_memory", _value(data.card.available_memory)])
    for app in data.applications:
        writer.writerow(["application", app.aid or "", "name", app.name])
        writer.writerow(["application", app.aid or "", "kind", app.kind.value])
    for entry in data.files:
        writer.writerow(["file", entry.path, "fid", entry.fid])
        writer.writerow(["file", entry.path, "status", entry.status.value])
        writer.writerow(["file", entry.path, "size", _value(entry.size)])
        writer.writerow(["file", entry.path, "partial", entry.partial])
        writer.writerow(["file", entry.path, "decoded", _value(entry.decoded)])
    network = data.network
    writer.writerow(["network", "", "spn", _value(network.spn)])
    for pnn in network.pnn:
        writer.writerow(["network", "", f"pnn[{pnn.record}]", _value(pnn.text)])
    for opl in network.opl:
        writer.writerow(
            ["network", "", f"opl[{opl.record}]", f"{opl.plmn} {opl.lac_min}-{opl.lac_max} {opl.network_name}"]
        )
    for spdi_entry in network.spdi:
        writer.writerow(["network", "", "spdi", spdi_entry.plmn])
    for table_name, table in data.services.items():
        writer.writerow(["service", table_name, "raw", table.raw])
        for service in table.entries:
            if service.available or service.enabled:
                writer.writerow(
                    ["service", table_name, str(service.number), service.name]
                )
    for apdu in data.apdu_log:
        writer.writerow(
            [
                "apdu",
                "",
                f"{apdu.sequence}.type",
                "WRITE" if apdu.write_class else "read",
            ]
        )
        writer.writerow(["apdu", "", f"{apdu.sequence}.command", apdu.command])
        writer.writerow(["apdu", "", f"{apdu.sequence}.status", apdu.status_word])
    for warning in data.warnings:
        writer.writerow(["warning", "", warning.category, warning.message])
    for error in data.errors:
        writer.writerow(["error", "", error.category, error.message])
    return buffer.getvalue()
