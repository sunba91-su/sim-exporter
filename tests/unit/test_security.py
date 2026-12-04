from __future__ import annotations

import pytest
from tests.mocks.mock_backend import MockCardBackend

from sim_analyzer.applications.analyzer import CardAnalyzer
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.integrations.pysim_adapter import PySimAdapter
from sim_analyzer.models import DecodedField, FcpInfo, FileEntry, FileStructure
from sim_analyzer.security.metadata import build_security_metadata, metadata_from_fcp
from sim_analyzer.security.redaction import Redactor, mask_identifier, stable_fingerprint


def test_mask_identifier_preserves_shape() -> None:
    masked = mask_identifier("8949440000001155314")
    assert masked.startswith("89")
    assert masked.endswith("5314")
    assert "*" in masked
    assert len(masked) == len("8949440000001155314")
    assert "944000000" not in masked


def test_fingerprint_is_stable_and_not_reversible() -> None:
    first = stable_fingerprint("8949440000001155314")
    second = stable_fingerprint("8949440000001155314")
    assert first == second
    assert first.startswith("sha256:")
    assert "894944" not in first


def test_redactor_handles_nested_keys() -> None:
    redactor = Redactor()
    payload = {
        "iccid": "8949440000001155314",
        "nested": [{"imsi": "432201234567890"}],
        "spn": "SHATEL mobile",
    }
    redacted = redactor.redact(payload)
    assert redacted["iccid"].startswith("89")
    assert redacted["nested"][0]["imsi"].startswith("43")
    assert redacted["spn"] == "SHATEL mobile"


def test_report_redaction_removes_sensitive_values() -> None:
    session = CardSession(MockCardBackend())
    session.connect()
    report = CardAnalyzer(session).analyze()
    raw_iccid = report.card.iccid
    assert raw_iccid
    redacted = Redactor().redact_report(report)
    dumped = redacted.model_dump_json()
    assert redacted.redacted is True
    assert redacted.card.iccid is not None
    assert "*" in redacted.card.iccid
    iccid_file = next(entry for entry in redacted.files if entry.path == "MF/EF.ICCID")
    assert iccid_file.raw is not None and "*" in iccid_file.raw
    assert iccid_file.decoded is not None and "*" in str(iccid_file.decoded)
    assert all("redacted" in entry.response.lower() for entry in redacted.apdu_log if entry.response)
    assert redacted.apdu_log[0].status_word
    assert raw_iccid not in dumped


def test_report_can_be_exported_unredacted_explicitly() -> None:
    session = CardSession(MockCardBackend())
    session.connect()
    report = CardAnalyzer(session).analyze()
    result = Redactor(redact=False).redact_report(report)
    assert result.redacted is False
    assert result.card.iccid == report.card.iccid


def test_security_metadata_never_infers_update_permission() -> None:
    fcp = FcpInfo(
        raw="620A8202412183026F468A0105",
        file_id="6F46",
        structure=FileStructure.TRANSPARENT,
        lifecycle="operational_activated",
        security_attributes={"compact": "261A0000", "referenced": "C60101"},
        size=17,
    )
    metadata = metadata_from_fcp("USIM/EF.SPN", fcp)
    assert metadata.file == "USIM/EF.SPN"
    assert metadata.compact_security == "261A0000"
    assert metadata.read_allowed is None
    assert metadata.update_allowed is None
    assert metadata.administrative_allowed is None
    assert any("not infer" in note.lower() for note in metadata.notes)


def test_build_security_metadata_includes_applications() -> None:
    session = CardSession(MockCardBackend())
    session.connect()
    report = CardAnalyzer(session).analyze()
    metadata = build_security_metadata(report.files, report.applications)
    assert any(item.file == "USIM/EF.SPN" for item in metadata)
    assert any("Security Domain" in item.file for item in metadata)


def test_redaction_covers_nested_sensitive_models_and_files() -> None:
    session = CardSession(MockCardBackend())
    session.connect()
    report = CardAnalyzer(session).analyze()
    report.card.imsi = "432201234567890"
    report.files.append(
        FileEntry(
            path="USIM/EF.IMSI",
            fid="6F07",
            name="EF.IMSI",
            raw="2143658709",
            decoded={"imsi": "432201234567890"},
            fields=[DecodedField(name="imsi", value="432201234567890")],
        )
    )
    redacted = Redactor().redact_report(report)
    dumped = redacted.model_dump_json()
    assert "432201234567890" not in dumped
    assert redacted.card.imsi is not None and "*" in redacted.card.imsi
    entry = next(item for item in redacted.files if item.name == "EF.IMSI")
    assert entry.raw is not None and "*" in entry.raw
    assert entry.decoded is not None and "*" in str(entry.decoded)
    assert entry.fields[0].value is not None and "*" in str(entry.fields[0].value)


def test_pysim_adapter_absence_is_safe() -> None:
    adapter = PySimAdapter()
    assert adapter.available is False
    assert adapter.version() is None


def test_pysim_adapter_can_report_explicit_path(monkeypatch: object) -> None:
    adapter = PySimAdapter(path="/nonexistent/pysim")
    assert adapter.available is False
    assert adapter.load_error is not None


def test_pysim_adapter_reads_environment_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SCA_PYSIM_PATH", "/nonexistent/from-env")
    adapter = PySimAdapter()
    assert adapter.path == "/nonexistent/from-env"
    assert adapter.available is False
