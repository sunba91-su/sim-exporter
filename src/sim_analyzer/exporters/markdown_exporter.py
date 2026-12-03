from __future__ import annotations

from sim_analyzer.exporters.base import sanitized
from sim_analyzer.models import AnalysisReport


def _cell(value: object) -> str:
    text = "" if value is None else str(value)
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", "<br>")


def to_markdown(report: AnalysisReport, *, redact: bool = True) -> str:
    data = sanitized(report, redact)
    lines: list[str] = [
        "# SIM Card Analyzer Report",
        "",
        f"- Schema: `{data.schema_version}`",
        f"- Generated: `{data.generated_at.isoformat()}`",
        f"- Application version: `{data.app_version}`",
        f"- Read-only: `{data.read_only}`",
        f"- Offline: `{data.offline}`",
        f"- Redacted: `{data.redacted}`",
        "",
        "## Reader and Card",
        "",
        "| Field | Value |",
        "|---|---|",
    ]
    if data.reader:
        lines += [
            f"| Reader | {_cell(data.reader.name)} |",
            f"| Protocol | {_cell(data.reader.protocol)} |",
            f"| USB | {_cell(data.reader.usb_vid)}:{_cell(data.reader.usb_pid)} |",
        ]
    lines += [
        f"| ICCID | {_cell(data.card.iccid)} |",
        f"| Lifecycle | {_cell(data.card.lifecycle)} |",
        f"| UICC characteristics | {_cell(data.card.uicc_characteristics)} |",
        f"| Available memory | {_cell(data.card.available_memory)} bytes |",
        "",
        "## ATR",
        "",
        f"`{_cell(data.atr.raw if data.atr else 'unavailable')}`",
        "",
    ]
    if data.atr:
        lines += [
            f"- Protocol: {data.atr.protocol}",
            f"- Convention: {data.atr.convention}",
            f"- Historical bytes: `{data.atr.historical_bytes}`",
            f"- TCK: `{data.atr.tck or 'not present'}`",
            f"- Checksum valid: `{data.atr.checksum_valid}`",
            "",
        ]
    lines += ["## Applications", "", "| Name | AID | Kind | Source |", "|---|---|---|---|"]
    for app in data.applications:
        lines.append(
            f"| {_cell(app.name)} | `{_cell(app.aid)}` | {app.kind.value} | {_cell(app.source)} |"
        )
    lines += [
        "",
        "## Verified File Inventory",
        "",
        "| Path | FID | Status | Size | Records | Decoded |",
        "|---|---|---|---|---|---|",
    ]
    for entry in data.files:
        lines.append(
            "| {path} | `{fid}` | {status} | {size} | {records} | {decoded} |".format(
                path=_cell(entry.path),
                fid=_cell(entry.fid),
                status=entry.status.value,
                size=_cell(entry.size),
                records=_cell(entry.record_count),
                decoded=_cell(entry.decoded),
            )
        )
    network = data.network
    lines += [
        "",
        "## Network",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Service provider name | {_cell(network.spn)} |",
        f"| Home operator hint | {_cell(network.home_operator)} |",
        f"| Current registration | {_cell(network.registered_network_claim)} |",
    ]
    for pnn in network.pnn:
        lines.append(f"| PNN {pnn.record} | {_cell(pnn.text)} |")
    for opl in network.opl:
        lines.append(
            f"| OPL {opl.record} | {_cell(opl.plmn)} LAC {opl.lac_min}-{opl.lac_max} → "
            f"{_cell(opl.network_name)} |"
        )
    if network.spdi:
        lines.append(
            "| SPDI | " + ", ".join(f"{item.mcc}-{item.mnc}" for item in network.spdi) + " |"
        )
    lines += ["", "## Services", "", "| Table | Raw | Available | Enabled |", "|---|---|---|---|"]
    for name, table in data.services.items():
        lines.append(
            f"| {_cell(name)} | `{table.raw}` | {table.available_count} | {table.enabled_count} |"
        )
    lines += ["", "## Security Metadata", "", "| File | Lifecycle | Compact | Notes |", "|---|---|---|---|"]
    for item in data.security:
        lines.append(
            f"| {_cell(item.file)} | {_cell(item.lifecycle)} | {_cell(item.compact_security)} | "
            f"{_cell('; '.join(item.notes))} |"
        )
    lines += [
        "",
        "## APDU Communication",
        "",
        "| # | Command | Status | Time (ms) | Response |",
        "|---|---|---|---|---|",
    ]
    for entry in data.apdu_log[:100]:
        lines.append(
            f"| {entry.sequence} | `{entry.command}` | `{entry.status_word}` | "
            f"{entry.elapsed_ms:.3f} | {_cell(entry.response)} |"
        )
    lines += ["", "## Warnings and Errors", ""]
    for warning in data.warnings:
        lines.append(f"- **Warning ({warning.category}):** {_cell(warning.message)}")
    for error in data.errors:
        lines.append(f"- **Error ({error.category}):** {_cell(error.message)}")
    if not data.warnings and not data.errors:
        lines.append("- None recorded.")
    lines += ["", "## Limitations", ""]
    lines += [f"- {_cell(item)}" for item in data.limitations]
    lines.append("")
    return "\n".join(lines)
