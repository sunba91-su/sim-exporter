from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from sim_analyzer.config import AppConfig, normalize_protocol
from sim_analyzer.models import AnalysisReport, CardInfo, ReaderInfo


def test_default_config_is_read_only_offline_and_redacted() -> None:
    config = AppConfig()
    assert config.protocol == "auto"
    assert config.redact is True
    assert config.offline is True
    assert config.allow_writes is False
    assert config.timeout_ms == 10_000
    assert config.retries == 2
    assert config.reset_card is False


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("T=0", "T=0"),
        ("t0", "T=0"),
        ("0", "T=0"),
        (0, "T=0"),
        (1, "T=0"),
        ("T=1", "T=1"),
        ("t1", "T=1"),
        (2, "T=1"),
        ("auto", "auto"),
        (None, "auto"),
    ],
)
def test_protocol_normalization(value: object, expected: str) -> None:
    assert normalize_protocol(value) == expected


def test_protocol_normalization_rejects_nonsense() -> None:
    with pytest.raises(ValueError, match="Unsupported protocol"):
        normalize_protocol("T=9")


def test_forbid_writes_is_a_hard_constraint() -> None:
    with pytest.raises(ValidationError):
        AppConfig(allow_writes=True)


def test_report_is_json_serializable_and_versioned() -> None:
    report = AnalysisReport(
        generated_at=datetime(2026, 12, 3, tzinfo=UTC),
        app_version="0.1.0",
        reader=ReaderInfo(index=0, name="Mock Reader", card_present=True),
        card=CardInfo(atr="3B00"),
    )
    payload = report.model_dump(mode="json")
    assert payload["schema_version"] == "sca.report/v1"
    assert payload["generated_at"] == "2026-12-03T00:00:00Z"
    assert payload["reader"]["name"] == "Mock Reader"
    assert payload["read_only"] is True
