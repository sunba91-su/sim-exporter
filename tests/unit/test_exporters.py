from __future__ import annotations

import json
from pathlib import Path

from tests.mocks.mock_backend import MockCardBackend

from sim_analyzer.applications.analyzer import CardAnalyzer
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.exporters.base import export_report, report_schema, validate_payload
from sim_analyzer.exporters.compare import compare_reports
from sim_analyzer.exporters.csv_exporter import to_csv
from sim_analyzer.exporters.html_exporter import to_html
from sim_analyzer.exporters.json_exporter import to_json
from sim_analyzer.exporters.markdown_exporter import to_markdown
from sim_analyzer.models import FileStatus
from sim_analyzer.security.redaction import Redactor


def fixture_report():  # type: ignore[no-untyped-def]
    session = CardSession(MockCardBackend())
    session.connect()
    return CardAnalyzer(session).analyze()


def test_json_export_is_versioned_and_valid() -> None:
    text = to_json(fixture_report())
    payload = json.loads(text)
    assert payload["schema_version"] == "sca.report/v1"
    assert payload["read_only"] is True
    assert validate_payload(payload) == []
    assert "files" in payload


def test_json_export_redacts_iccid_by_default() -> None:
    report = fixture_report()
    raw_iccid = report.card.iccid
    payload = json.loads(to_json(report))
    assert payload["card"]["iccid"] != raw_iccid
    assert "*" in payload["card"]["iccid"]
    assert all(
        "redacted" in entry["response"] for entry in payload["apdu_log"] if entry["response"]
    )


def test_export_can_opt_out_of_redaction() -> None:
    report = fixture_report()
    payload = json.loads(to_json(report, redact=False))
    assert payload["card"]["iccid"] == report.card.iccid


def test_csv_export_contains_inventory_and_network_rows() -> None:
    text = to_csv(fixture_report())
    assert "USIM/EF.SPN" in text
    assert "network" in text
    assert "smart SHATELmobile+" in text
    assert text.count("\n") > 10


def test_markdown_export_has_required_sections() -> None:
    text = to_markdown(fixture_report())
    for heading in (
        "# SIM Card Analyzer Report",
        "## Reader and Card",
        "## ATR",
        "## Applications",
        "## Verified File Inventory",
        "## Network",
        "## Services",
        "## Security Metadata",
        "## APDU Communication",
        "## Warnings and Errors",
        "## Limitations",
    ):
        assert heading in text


def test_markdown_escapes_pipe_characters() -> None:
    report = fixture_report()
    report.network.spn = "operator|name"
    text = to_markdown(report)
    assert "operator\\|name" in text


def test_markdown_escapes_card_controlled_html() -> None:
    report = fixture_report()
    report.network.spn = "<script>alert(1)</script>"
    text = to_markdown(report)
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;" in text


def test_csv_neutralizes_spreadsheet_formulas() -> None:
    report = fixture_report()
    report.network.spn = "=HYPERLINK(\"http://example.invalid\")"
    text = to_csv(report)
    assert "'=HYPERLINK" in text


def test_html_is_standalone_and_escaped() -> None:
    report = fixture_report()
    report.network.spn = "<script>alert(1)</script>"
    text = to_html(report)
    assert text.startswith("<!doctype html>")
    assert "<style>" in text
    assert "<script>alert(1)</script>" not in text
    assert "&lt;script&gt;" in text
    assert "https://" not in text


def test_export_writes_file(tmp_path: Path) -> None:
    path = tmp_path / "report.json"
    returned = export_report(fixture_report(), "json", path)
    assert str(returned) == str(path)
    assert path.exists()
    assert json.loads(path.read_text())["schema_version"] == "sca.report/v1"


def test_schema_file_contains_required_top_level_fields() -> None:
    schema = report_schema()
    assert schema["$id"].startswith("sca.report")
    assert "schema_version" in schema["required"]
    assert "files" in schema["required"]


def test_validate_payload_reports_missing_fields() -> None:
    errors = validate_payload({"schema_version": "sca.report/v1"})
    assert errors
    assert any("generated_at" in error for error in errors)


def test_compare_reports_detects_file_and_network_changes() -> None:
    left = fixture_report()
    right = left.model_copy(deep=True)
    for entry in right.files:
        if entry.path == "USIM/EF.SPN":
            entry.status = FileStatus.RESTRICTED
            entry.decoded = None
    right.network.spn = "Other operator"
    diff = compare_reports(left, right)
    assert diff.identical is False
    assert any(change.path == "USIM/EF.SPN" for change in diff.changed_files)
    assert any("spn" in change.lower() for change in diff.network_changes)


def test_compare_identical_reports() -> None:
    left = fixture_report()
    right = left.model_copy(deep=True)
    diff = compare_reports(left, right)
    assert diff.identical is True
    assert diff.changed_files == []


def test_redaction_is_recursive_in_export() -> None:
    report = fixture_report()
    redacted = Redactor().redact_report(report)
    assert redacted.redacted is True
    assert all("*" in entry.response for entry in redacted.apdu_log if entry.response)
