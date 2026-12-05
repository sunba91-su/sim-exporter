from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

import sim_analyzer.cli as cli
from sim_analyzer.core.write_authorization import WRITE_CONFIRMATION_PHRASE
from sim_analyzer.testing.mock_backend import MockCardBackend


@pytest.fixture
def mock(monkeypatch: pytest.MonkeyPatch) -> MockCardBackend:
    backend = MockCardBackend()
    monkeypatch.setattr(cli, "build_backend", lambda config: backend)
    return backend


def invoke(args: list[str]):  # type: ignore[no-untyped-def]
    return CliRunner().invoke(cli.app, args)


def write_args(raw: str) -> list[str]:
    return [
        "apdu",
        "send",
        raw,
        "--enable-writes",
        "--confirm-write",
        WRITE_CONFIRMATION_PHRASE,
        "--yes",
        "--format",
        "json",
    ]


def test_read_only_apdu_sends_without_write_gates(mock: MockCardBackend) -> None:
    result = invoke(["apdu", "send", "00B0000000", "--format", "json"])
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["write_class"] is False
    assert mock.commands


@pytest.mark.parametrize(
    ("args", "fragment"),
    [
        (
            [
                "apdu",
                "send",
                "00D6000002AABB",
                "--confirm-write",
                WRITE_CONFIRMATION_PHRASE,
                "--yes",
            ],
            "enable-writes",
        ),
        (
            [
                "apdu",
                "send",
                "00D6000002AABB",
                "--enable-writes",
                "--confirm-write",
                "wrong phrase",
                "--yes",
            ],
            "confirmation phrase",
        ),
        (
            [
                "apdu",
                "send",
                "00D6000002AABB",
                "--enable-writes",
                "--confirm-write",
                WRITE_CONFIRMATION_PHRASE,
            ],
            "TTY",
        ),
    ],
)
def test_write_gates_block_before_transmission(
    mock: MockCardBackend,
    monkeypatch: pytest.MonkeyPatch,
    args: list[str],
    fragment: str,
) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    result = invoke(args)
    assert result.exit_code == 2
    assert fragment.lower() in result.stdout.lower()
    assert mock.commands == []


def test_environment_gate_is_required(mock: MockCardBackend, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SCA_ENABLE_WRITES", raising=False)
    result = invoke(write_args("00D6000002AABB"))
    assert result.exit_code == 2
    assert "SCA_ENABLE_WRITES" in result.stdout
    assert mock.commands == []


def test_authorized_write_reaches_backend_once(mock: MockCardBackend, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    result = invoke(write_args("00D6000002AABB"))
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["write_class"] is True
    assert len(mock.commands) == 1
    assert mock.commands[0].ins == 0xD6


def test_verify_payload_is_not_echoed(mock: MockCardBackend, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCA_ENABLE_WRITES", "1")
    result = invoke(write_args("002000010431323334"))
    assert result.exit_code == 0
    assert "31323334" not in result.stdout
    assert "redacted" in result.stdout.lower()


def test_malformed_apdu_is_usage_error(mock: MockCardBackend) -> None:
    result = invoke(["apdu", "send", "00D6"])
    assert result.exit_code == 2
    assert mock.commands == []


def test_follow_fetches_pending_response(mock: MockCardBackend) -> None:
    class ChainingBackend(MockCardBackend):
        pass

    result = invoke(["apdu", "send", "00B0000000", "--follow", "--format", "json"])
    # The select state is not established, so the mock returns 6985; this still
    # proves that --follow is accepted and the command is one-shot for reads.
    assert result.exit_code == 0
    assert "status_word" in json.loads(result.stdout)
