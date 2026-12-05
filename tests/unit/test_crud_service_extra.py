from __future__ import annotations

from pathlib import Path

from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.fcp import parse_fcp
from sim_analyzer.core.write_authorization import (
    WRITE_CONFIRMATION_PHRASE,
    WriteAuthorization,
)
from sim_analyzer.crud.service import CrudService
from sim_analyzer.filesystem.models import FileDefinition
from sim_analyzer.filesystem.registry import get_definition
from sim_analyzer.models import FileStructure
from sim_analyzer.testing.mock_backend import MockCardBackend


def auth() -> WriteAuthorization:
    return WriteAuthorization(
        enabled=True,
        phrase=WRITE_CONFIRMATION_PHRASE,
        operator_confirmed=True,
        source="tui",
    )


def make(tmp_path: Path) -> tuple[CrudService, MockCardBackend]:
    backend = MockCardBackend(require_adm=True)
    session = CardSession(backend)
    session.connect()
    return CrudService(session, auth(), backup_dir=tmp_path), backend


def test_fcp_builder_structures() -> None:
    transparent = FileDefinition(
        "EF.T", 0x6F10, "USIM", FileStructure.TRANSPARENT, size=10
    )
    parsed = parse_fcp(CrudService.build_fcp(transparent))
    assert parsed.file_id == "6F10"
    assert parsed.structure == FileStructure.TRANSPARENT

    linear = FileDefinition(
        "EF.L",
        0x6F11,
        "USIM",
        FileStructure.LINEAR_FIXED,
        record_length=4,
        record_count=2,
    )
    parsed = parse_fcp(CrudService.build_fcp(linear))
    assert parsed.record_length == 4
    assert parsed.record_count == 2

    cyclic = FileDefinition(
        "EF.C",
        0x6F12,
        "USIM",
        FileStructure.CYCLIC,
        record_length=4,
        record_count=2,
    )
    assert parse_fcp(CrudService.build_fcp(cyclic)).structure == FileStructure.CYCLIC

    df = FileDefinition("DF.T", 0x5F10, "USIM", FileStructure.DF)
    assert parse_fcp(CrudService.build_fcp(df)).structure == FileStructure.DF


def test_operations_require_adm(tmp_path: Path) -> None:
    service, backend = make(tmp_path)
    definition = get_definition("USIM", "EF.SPN")
    assert definition is not None
    result = service.update_file(definition, data=b"x" * 17)
    assert result.success is False
    assert service.create_file(definition).success is False
    assert service.delete_file(definition).success is False
    assert not any(command.ins in {0xD6, 0xE0, 0xE4} for command in backend.commands)


def test_verify_adm_accepts_bytes_and_rejects_long(tmp_path: Path) -> None:
    service, _ = make(tmp_path)
    assert service.verify_adm(b"12345678") is True
    service2, _ = make(tmp_path)
    try:
        service2.verify_adm("123456789")
    except Exception as exc:
        assert "1..8" in str(exc)
    else:
        raise AssertionError("long ADM should fail")


def test_decoded_opl_pads_unused_records(tmp_path: Path) -> None:
    service, backend = make(tmp_path)
    service.verify_adm("12345678")
    definition = get_definition("USIM", "EF.OPL")
    assert definition is not None
    result = service.update_decoded(
        definition,
        [
            {
                "mcc": "432",
                "mnc": "20",
                "lac_min": "0000",
                "lac_max": "FFFE",
                "pnn_record": 1,
            }
        ],
    )
    assert result.verified is True
    assert len(backend.files["USIM"][0x6FC6].records) == 10
    assert backend.files["USIM"][0x6FC6].records[1] == b"\xff" * 8


def test_decoded_spdi_pads_to_file_size(tmp_path: Path) -> None:
    service, backend = make(tmp_path)
    service.verify_adm("12345678")
    definition = get_definition("USIM", "EF.SPDI")
    assert definition is not None
    result = service.update_decoded(definition, ["432-20"])
    assert result.verified is True
    assert backend.files["USIM"][0x6FCD].data.endswith(b"\xff")
    assert len(backend.files["USIM"][0x6FCD].data) == 29


def test_raw_record_update(tmp_path: Path) -> None:
    service, backend = make(tmp_path)
    service.verify_adm("12345678")
    definition = get_definition("USIM", "EF.PNN")
    assert definition is not None
    records = [b"\xff" * 48 for _ in range(10)]
    result = service.update_file(definition, records=records)
    assert result.success is True
    assert result.verified is True
    assert backend.files["USIM"][0x6FC5].records == records
