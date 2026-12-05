from __future__ import annotations

import json
from pathlib import Path

import pytest

from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.write_authorization import (
    WRITE_CONFIRMATION_PHRASE,
    WriteAuthorization,
)
from sim_analyzer.crud.encoders import encode_spn
from sim_analyzer.crud.service import CrudService
from sim_analyzer.exceptions import AuthenticationFailedError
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


def make_service(tmp_path: Path) -> tuple[CrudService, MockCardBackend]:
    backend = MockCardBackend(require_adm=True)
    session = CardSession(backend)
    session.connect()
    return CrudService(session, auth(), backup_dir=tmp_path), backend


def test_wrong_adm_sends_no_write(tmp_path: Path) -> None:
    service, backend = make_service(tmp_path)
    before = len(backend.commands)
    with pytest.raises(AuthenticationFailedError):
        service.verify_adm("wrong")
    assert len(backend.commands) == before + 1
    assert backend.commands[-1].ins == 0x20
    assert backend.adm_verified is False


def test_63cx_is_not_retried(tmp_path: Path) -> None:
    service, backend = make_service(tmp_path)
    with pytest.raises(AuthenticationFailedError):
        service.verify_adm("wrong")
    assert len([command for command in backend.commands if command.ins == 0x20]) == 1


def test_update_spn_creates_backup_and_verifies(tmp_path: Path) -> None:
    service, backend = make_service(tmp_path)
    service.verify_adm("12345678")
    definition = get_definition("USIM", "EF.SPN")
    assert definition is not None
    result = service.update_decoded(
        definition,
        {"text": "Lab Net", "show_in_hplmn": True, "hide_in_oplmn": False},
    )
    assert result.verified is True
    assert backend.files["USIM"][0x6F46].data == encode_spn("Lab Net")
    assert result.backup_path is not None
    assert Path(result.backup_path).exists()
    backup = json.loads(Path(result.backup_path).read_text())
    assert backup["path"] == "USIM/EF.SPN"
    assert backup["raw"]


def test_update_records_round_trip(tmp_path: Path) -> None:
    service, backend = make_service(tmp_path)
    service.verify_adm("12345678")
    definition = get_definition("USIM", "EF.PNN")
    assert definition is not None
    names = ["Lab Net"] + [None] * 9
    result = service.update_decoded(definition, names)
    assert result.verified is True
    assert len(backend.files["USIM"][0x6FC5].records) == 10
    assert backend.files["USIM"][0x6FC5].records[0].startswith(b"\x43")


def test_create_and_delete_registry_file(tmp_path: Path) -> None:
    service, _backend = make_service(tmp_path)
    service.verify_adm("12345678")
    definition = FileDefinition(
        "EF.LABTEST",
        0x6F99,
        "USIM",
        FileStructure.TRANSPARENT,
        "raw",
        size=4,
    )
    created = service.create_file(definition)
    assert created.success is True
    assert created.verified is True
    deleted = service.delete_file(definition)
    assert deleted.success is True
    assert deleted.verified is True


def test_delete_requires_adm(tmp_path: Path) -> None:
    service, backend = make_service(tmp_path)
    definition = get_definition("USIM", "EF.EHPLMNPI")
    assert definition is not None
    with pytest.raises(AuthenticationFailedError):
        service.verify_adm("wrong")
    result = service.delete_file(definition)
    # The operation still selects/applies the ADM requirement, but no E4 is sent
    # until verify succeeds.
    assert result.success is False
    assert not any(command.ins == 0xE4 for command in backend.commands)


def test_read_back_mismatch_is_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    service, _backend = make_service(tmp_path)
    service.verify_adm("12345678")
    definition = get_definition("USIM", "EF.SPN")
    assert definition is not None
    calls = {"count": 0}

    def wrong_read(*args: object, **kwargs: object) -> tuple[bytes, list[bytes]]:
        calls["count"] += 1
        if calls["count"] == 1:
            return encode_spn("old"), []
        return b"mismatch", []

    monkeypatch.setattr(service, "_read_current", wrong_read)
    result = service.update_decoded(definition, {"text": "new"})
    assert result.success is True
    assert result.verified is False
