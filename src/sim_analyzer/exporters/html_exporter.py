from __future__ import annotations

import html
from collections.abc import Sequence

from sim_analyzer.exporters.base import sanitized
from sim_analyzer.models import AnalysisReport


def _e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    head = "".join(f"<th>{_e(item)}</th>" for item in headers)
    body = "".join(
        "<tr>" + "".join(f"<td>{_e(item)}</td>" for item in row) + "</tr>" for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def to_html(report: AnalysisReport, *, redact: bool = True) -> str:
    data = sanitized(report, redact)
    card_rows: list[list[object]] = [
        ["ICCID", data.card.iccid],
        ["Lifecycle", data.card.lifecycle],
        ["UICC characteristics", data.card.uicc_characteristics],
        ["Available memory", f"{data.card.available_memory} bytes" if data.card.available_memory else None],
        ["Reader", data.reader.name if data.reader else None],
        ["Protocol", data.reader.protocol if data.reader else None],
    ]
    app_rows: list[list[object]] = [
        [app.name, app.aid, app.kind.value, app.source] for app in data.applications
    ]
    file_rows: list[list[object]] = [
        [
            entry.path,
            entry.fid,
            entry.status.value,
            entry.size,
            entry.record_count,
            "yes" if entry.partial else "no",
            entry.decoded,
        ]
        for entry in data.files
    ]
    network_rows: list[list[object]] = [
        ["Service provider name", data.network.spn],
        ["Home operator hint", data.network.home_operator],
        ["Current registration", data.network.registered_network_claim],
    ]
    for pnn in data.network.pnn:
        network_rows.append([f"PNN {pnn.record}", pnn.text])
    for opl in data.network.opl:
        network_rows.append(
            [
                f"OPL {opl.record}",
                f"{opl.plmn} LAC {opl.lac_min}-{opl.lac_max} → {opl.network_name}",
            ]
        )
    service_rows: list[list[object]] = [
        [name, table.raw, table.available_count, table.enabled_count]
        for name, table in data.services.items()
    ]
    security_rows: list[list[object]] = [
        [item.file, item.lifecycle, item.compact_security, "; ".join(item.notes)]
        for item in data.security
    ]
    apdu_rows: list[list[object]] = [
        [
            entry.sequence,
            entry.command,
            entry.status_word,
            f"{entry.elapsed_ms:.3f}",
            "WRITE" if entry.write_class else "read",
            entry.response,
        ]
        for entry in data.apdu_log[:100]
    ]
    warnings = "".join(
        f"<li><strong>{_e(item.category)}:</strong> {_e(item.message)}</li>" for item in data.warnings
    )
    errors = "".join(
        f"<li><strong>{_e(item.category)}:</strong> {_e(item.message)}</li>" for item in data.errors
    )
    limitations = "".join(f"<li>{_e(item)}</li>" for item in data.limitations)
    atr_raw = data.atr.raw if data.atr else "unavailable"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SIM Card Analyzer Report</title>
<style>
:root {{ color-scheme: dark; --bg:#0b1016; --panel:#111a23; --text:#d8e2ea; --muted:#8fa3b3; --accent:#38bdf8; --line:#243442; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; background: var(--bg); color: var(--text); font: 14px/1.5 system-ui, sans-serif; }}
main {{ max-width: 1500px; margin: 0 auto; padding: 32px; }}
h1, h2 {{ color: var(--accent); }}
h1 {{ margin-bottom: 4px; }}
.meta {{ color: var(--muted); }}
section {{ background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 20px; margin: 18px 0; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ border-bottom: 1px solid var(--line); padding: 7px 9px; text-align: left; vertical-align: top; }}
th {{ color: var(--accent); }}
code, .mono {{ font-family: ui-monospace, monospace; }}
ul {{ margin: 0; }}
</style>
</head>
<body>
<main>
<h1>SIM Card Analyzer Report</h1>
<p class="meta">Schema {_e(data.schema_version)} · generated {_e(data.generated_at.isoformat())} · v{_e(data.app_version)}</p>
<section><h2>Reader and Card</h2>{_table(["Field", "Value"], card_rows)}</section>
<section><h2>ATR</h2><p class="mono">{_e(atr_raw)}</p></section>
<section><h2>Applications</h2>{_table(["Name", "AID", "Kind", "Source"], app_rows)}</section>
<section><h2>Verified File Inventory</h2>{_table(["Path", "FID", "Status", "Size", "Records", "Partial", "Decoded"], file_rows)}</section>
<section><h2>Network</h2>{_table(["Field", "Value"], network_rows)}</section>
<section><h2>Services</h2>{_table(["Table", "Raw", "Available", "Enabled"], service_rows)}</section>
<section><h2>Security Metadata</h2>{_table(["File", "Lifecycle", "Compact", "Notes"], security_rows)}</section>
<section><h2>APDU Communication</h2>{_table(["#", "Command", "Status", "Time (ms)", "Type", "Response"], apdu_rows)}</section>
<section><h2>Warnings and Errors</h2><ul>{warnings}{errors or "<li>None recorded.</li>"}</ul></section>
<section><h2>Limitations</h2><ul>{limitations}</ul></section>
</main>
</body>
</html>
"""
