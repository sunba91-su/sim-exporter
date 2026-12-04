from __future__ import annotations

import json
from importlib.resources import files
from pathlib import Path
from typing import cast

from sim_analyzer.exceptions import ExportError
from sim_analyzer.models import AnalysisReport
from sim_analyzer.security.redaction import Redactor

SUPPORTED_FORMATS = ("json", "csv", "markdown", "html")


def report_schema() -> dict[str, object]:
    path = files("sim_analyzer.data").joinpath("report.schema.json")
    return cast(dict[str, object], json.loads(path.read_text(encoding="utf-8")))


def validate_payload(payload: dict[str, object]) -> list[str]:
    schema = report_schema()
    required = schema.get("required", [])
    errors: list[str] = []
    if not isinstance(required, list):
        return ["Schema has no valid required list"]
    for field in required:
        if field not in payload:
            errors.append(f"missing required field: {field}")
    if payload.get("schema_version") != "sca.report/v1":
        errors.append("schema_version must be sca.report/v1")
    return errors


def export_report(
    report: AnalysisReport,
    format: str,
    output: str | Path | None = None,
    *,
    redact: bool = True,
) -> str | Path:
    from sim_analyzer.exporters.csv_exporter import to_csv
    from sim_analyzer.exporters.html_exporter import to_html
    from sim_analyzer.exporters.json_exporter import to_json
    from sim_analyzer.exporters.markdown_exporter import to_markdown

    fmt = format.lower()
    if fmt == "json":
        text = to_json(report, redact=redact)
    elif fmt == "csv":
        text = to_csv(report, redact=redact)
    elif fmt in {"md", "markdown"}:
        text = to_markdown(report, redact=redact)
    elif fmt == "html":
        text = to_html(report, redact=redact)
    else:
        raise ExportError(f"Unsupported export format {format!r}; choose {', '.join(SUPPORTED_FORMATS)}")
    if output is None:
        return text
    path = Path(output).expanduser()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise ExportError(f"Cannot write report to {path}: {exc}") from exc
    return path


def sanitized(report: AnalysisReport, redact: bool) -> AnalysisReport:
    return Redactor(redact=redact).redact_report(report)
