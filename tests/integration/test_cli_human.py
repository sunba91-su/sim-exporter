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
def mock(monkeypatch: pytest.MonkeyPatch) -> MockCardBackend:
    backend = MockCardBackend()
    monkeypatch.setattr(cli, "build_backend", lambda config: backend)
    return backend


def test_root_shows_help() -> None:
    result = CliRunner().invoke(cli.app, [])
    assert result.exit_code == 0
    assert "SIM Card Analyzer" in result.stdout


def test_doctor_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["doctor"])
    assert result.exit_code == 0
    assert "Healthy" in result.stdout


def test_readers_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["readers", "list"])
    assert result.exit_code == 0
    assert "AU9540" in result.stdout


def test_card_atr_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["card", "atr"])
    assert result.exit_code == 0
    assert "ATR" in result.stdout
    assert "T=0" in result.stdout


def test_card_info_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["card", "info"])
    assert result.exit_code == 0
    assert "Card Information" in result.stdout


def test_applications_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["applications", "list"])
    assert result.exit_code == 0
    assert "Applications" in result.stdout


def test_filesystem_scan_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["filesystem", "scan"])
    assert result.exit_code == 0
    assert "USIM/EF.SPN" in result.stdout


def test_filesystem_tree_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["filesystem", "tree"])
    assert result.exit_code == 0
    assert "USIM" in result.stdout


def test_network_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["network", "analyze"])
    assert result.exit_code == 0
    assert "SPN" in result.stdout
    assert "smart SHATELmobile+" in result.stdout


def test_services_rich(mock: MockCardBackend) -> None:
    usim = CliRunner().invoke(cli.app, ["services", "usim"])
    isim = CliRunner().invoke(cli.app, ["services", "isim"])
    assert usim.exit_code == 0
    assert "Service Provider Name" in usim.stdout
    assert isim.exit_code == 0
    assert "P-CSCF" in isim.stdout


def test_security_rich(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["security", "metadata"])
    assert result.exit_code == 0
    assert "Security Metadata" in result.stdout


def test_report_generate_default_path(
    mock: MockCardBackend, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(cli.app, ["report", "generate"])
    assert result.exit_code == 0
    assert list((tmp_path / "reports").glob("sca-*.md"))


def test_report_generate_stdout(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["report", "generate", "--stdout", "--format", "markdown"])
    assert result.exit_code == 0
    assert "# SIM Card Analyzer Report" in result.stdout


def test_report_compare_rich(mock: MockCardBackend, tmp_path: Path) -> None:
    session = CardSession(MockCardBackend())
    session.connect()
    report = CardAnalyzer(session).analyze()
    left = tmp_path / "left.json"
    right = tmp_path / "right.json"
    export_report(report, "json", left)
    export_report(report.model_copy(update={"redacted": True}), "json", right)
    result = CliRunner().invoke(cli.app, ["report", "compare", str(left), str(right)])
    assert result.exit_code == 0
    assert "Identical" in result.stdout


def test_invalid_protocol_exit_code(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["--protocol", "T=9", "version"])
    assert result.exit_code == 2


def test_offline_cannot_be_disabled(mock: MockCardBackend) -> None:
    result = CliRunner().invoke(cli.app, ["--no-offline", "version"])
    assert result.exit_code == 2


def test_error_rich_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "build_backend", lambda config: MockCardBackend(readers=[]))
    result = CliRunner().invoke(cli.app, ["card", "info"])
    assert result.exit_code == 3
    assert "Error" in result.stdout


def test_bad_report_file(mock: MockCardBackend, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    result = CliRunner().invoke(cli.app, ["report", "compare", str(bad), str(bad), "--format", "json"])
    assert result.exit_code == 2


def test_no_card_doctor_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "build_backend", lambda config: MockCardBackend(readers=[]))
    result = CliRunner().invoke(cli.app, ["doctor", "--format", "json"])
    assert result.exit_code == 3
    payload = json.loads(result.stdout)
    assert payload["healthy"] is False
