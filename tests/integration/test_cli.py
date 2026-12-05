from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

import sim_analyzer.cli as cli
from sim_analyzer.applications.analyzer import CardAnalyzer
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.exporters.base import export_report
from sim_analyzer.testing.mock_backend import MockCardBackend


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def invoke(mock: MockCardBackend, args: list[str]):  # type: ignore[no-untyped-def]
    return CliRunner().invoke(cli.app, args)


@pytest.fixture
def mock(monkeypatch: pytest.MonkeyPatch) -> MockCardBackend:
    backend = MockCardBackend()
    monkeypatch.setattr(cli, "build_backend", lambda config: backend)
    return backend


def test_help(runner: CliRunner) -> None:
    result = runner.invoke(cli.app, ["--help"])
    assert result.exit_code == 0
    assert "doctor" in result.stdout


def test_version_json(runner: CliRunner) -> None:
    result = runner.invoke(cli.app, ["version", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["name"] == "sim-card-analyzer"
    assert payload["version"] == "0.3.0"
    assert payload["schema_version"] == "sca.report/v1"


def test_version_uses_global_format(runner: CliRunner) -> None:
    result = runner.invoke(cli.app, ["--format", "json", "version"])
    assert result.exit_code == 0
    assert json.loads(result.stdout)["version"] == "0.3.0"


def test_markdown_alias_is_accepted_for_reports(mock: MockCardBackend) -> None:
    result = invoke(mock, ["--format", "md", "report", "generate", "--stdout"])
    assert result.exit_code == 0
    assert "# SIM Card Analyzer Report" in result.stdout


def test_non_json_format_is_rejected_for_leaf_commands(mock: MockCardBackend) -> None:
    result = invoke(mock, ["readers", "list", "--format", "csv"])
    assert result.exit_code == 2
    assert "Unsupported format" in result.stdout


def test_readers_list_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["readers", "list", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["readers"][0]["usb_vid"] == "058F"


def test_doctor_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["doctor", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["healthy"] is True
    assert {check["name"] for check in payload["checks"]} >= {
        "python",
        "pyscard",
        "pcsc",
        "reader",
        "card",
        "atr",
    }


def test_card_atr_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["card", "atr", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["atr"]["protocol"] == "T=0"
    assert payload["atr"]["tck"] == "BF"


def test_card_info_json_is_redacted(mock: MockCardBackend) -> None:
    result = invoke(mock, ["card", "info", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["schema_version"] == "sca.report/v1"
    assert "*" in payload["card"]["iccid"]
    assert payload["card"]["available_memory"] == 237208


def test_applications_list_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["applications", "list", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    aids = {app["aid"] for app in payload["applications"] if app["aid"]}
    assert "A0000000871002FFFFFFFF8907090000" in aids


def test_filesystem_scan_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["filesystem", "scan", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    paths = {entry["path"] for entry in payload["files"]}
    assert "USIM/EF.SPN" in paths


def test_filesystem_tree_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["filesystem", "tree", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    names = {node["name"] for node in payload["tree"]}
    assert {"MF", "USIM", "ISIM"} <= names


def test_network_analyze_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["network", "analyze", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert [item["plmn"] for item in payload["network"]["spdi"]] == [
        "432-08",
        "432-20",
        "432-01",
    ]


def test_services_usim_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["services", "usim", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["service_table"]["name"] == "USIM Service Table"


def test_services_isim_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["services", "isim", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["service_table"]["name"] == "ISIM Service Table"


def test_security_metadata_json(mock: MockCardBackend) -> None:
    result = invoke(mock, ["security", "metadata", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert any("Security Domain" in item["file"] for item in payload["security"])


def test_report_generate_writes_file(
    mock: MockCardBackend, tmp_path: Path
) -> None:
    path = tmp_path / "report.json"
    result = invoke(
        mock,
        ["report", "generate", "--format", "json", "--output", str(path)],
    )
    assert result.exit_code == 0
    payload = json.loads(path.read_text())
    assert payload["schema_version"] == "sca.report/v1"
    assert "written" in result.stdout.lower() or str(path) in result.stdout


def test_report_compare_json(
    mock: MockCardBackend, tmp_path: Path
) -> None:
    session = CardSession(MockCardBackend())
    session.connect()
    left = CardAnalyzer(session).analyze()
    right = left.model_copy(deep=True)
    right.network.spn = "Changed"
    left_path = tmp_path / "left.json"
    right_path = tmp_path / "right.json"
    export_report(left, "json", left_path)
    export_report(right, "json", right_path)
    result = invoke(
        mock,
        ["report", "compare", str(left_path), str(right_path), "--format", "json"],
    )
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["identical"] is False
    assert payload["network_changes"]


def test_no_reader_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "build_backend", lambda config: MockCardBackend(readers=[]))
    result = CliRunner().invoke(cli.app, ["card", "atr", "--format", "json"])
    assert result.exit_code == 3
    payload = json.loads(result.stdout)
    assert payload["category"] == "no_reader"


def test_invalid_format_exit_code(mock: MockCardBackend) -> None:
    result = invoke(mock, ["readers", "list", "--format", "yaml"])
    assert result.exit_code == 2


def test_global_options_before_command(mock: MockCardBackend) -> None:
    result = invoke(mock, ["--format", "json", "readers", "list"])
    assert result.exit_code == 0
    assert "readers" in json.loads(result.stdout)
