from __future__ import annotations

import threading

import pytest
from tests.mocks.mock_backend import ISIM_AID, USIM_AID, MockCardBackend

from sim_analyzer.config import AppConfig
from sim_analyzer.core.apdu import CommandAPDU, ResponseAPDU
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.exceptions import (
    CardRemovedError,
    CardUnpoweredError,
    CommunicationError,
    PolicyViolationError,
)
from sim_analyzer.models import FileStructure


def make_session(**kwargs: object) -> tuple[CardSession, MockCardBackend]:
    backend = MockCardBackend(**kwargs)  # type: ignore[arg-type]
    session = CardSession(backend, AppConfig(timeout_ms=1000))
    return session, backend


def test_select_master_file_collects_get_response() -> None:
    session, backend = make_session()
    session.connect()
    response = session.select_file(0x3F00)
    assert response.status_word == 0x9000
    assert response.data.hex().upper().startswith("622A82027821")
    assert len(session.apdu_log) == 2
    assert session.apdu_log[0].command == "00A40004023F00"
    assert session.apdu_log[1].command == "00C000002C"
    assert not backend.max_active_transmits > 1


def test_select_application_usim() -> None:
    session, _ = make_session()
    session.connect()
    response = session.select_application(USIM_AID)
    assert response.is_success
    assert response.data


def test_read_binary_and_record() -> None:
    session, _ = make_session()
    session.connect()
    session.select_application(USIM_AID)
    session.select_file(0x6F46)
    response = session.read_binary(0, 17)
    assert response.is_success
    assert response.data.startswith(b"\x01SHATEL")
    session.select_file(0x6FC5)
    record = session.read_record(1, 0x40)
    assert record.is_success
    assert b"\x43" in record.data


def test_isim_application_and_domain() -> None:
    session, _ = make_session()
    session.connect()
    session.select_application(ISIM_AID)
    session.select_file(0x6F03)
    domain = session.read_binary(0, 0x100)
    assert b"ims.mnc008.mcc432" in domain.data


def test_policy_violation_reaches_backend_zero_times() -> None:
    session, backend = make_session()
    session.connect()
    before = len(backend.commands)
    with pytest.raises(PolicyViolationError):
        session.transmit(CommandAPDU(0x00, 0xD6, 0x00, 0x00, b"\x01\x02"))
    assert len(backend.commands) == before
    assert session.apdu_log == []


def test_card_removed_during_get_response() -> None:
    session, _ = make_session(remove_after=1)
    session.connect()
    with pytest.raises(CardRemovedError):
        session.select_file(0x3F00)
    assert session.connected is False


def test_wrong_length_is_retried_with_corrected_le() -> None:
    class WrongLengthBackend(MockCardBackend):
        def __init__(self) -> None:
            super().__init__()
            self.wrong_length_sent = False

        def transmit(self, apdu: CommandAPDU) -> ResponseAPDU:
            if apdu.ins == 0xB0 and not self.wrong_length_sent:
                self.wrong_length_sent = True
                self.commands.append(apdu)
                return ResponseAPDU(b"", 0x6C, 0x0A)
            return super().transmit(apdu)

    backend = WrongLengthBackend()
    session = CardSession(backend, AppConfig())
    session.connect()
    session.select_file(0x3F00)
    session.select_file(0x2FE2)
    response = session.read_binary(0, 0x20)
    assert response.is_success
    assert backend.commands[-1].le == 0x0A


def test_select_ef_fcp_metadata() -> None:
    session, _ = make_session()
    session.connect()
    session.select_application(USIM_AID)
    fcp = session.select_file(0x6F46, parse=True)
    assert fcp is not None
    assert fcp.structure == FileStructure.TRANSPARENT
    assert fcp.size == 17


def test_transmit_is_serialized_across_threads() -> None:
    session, backend = make_session(latency=0.01)
    session.connect()
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            session.transmit(CommandAPDU.status())
        except BaseException as exc:  # pragma: no cover - failure path
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=2)
    assert errors == []
    assert backend.max_active_transmits == 1


def test_reconnect_after_unpowered() -> None:
    session, _ = make_session()
    session.connect()
    session.disconnect()
    assert session.connected is False
    session.connect()
    assert session.connected is True


def test_connect_retries_transient_unpowered() -> None:
    class FlakyBackend(MockCardBackend):
        attempts = 0

        def connect(self, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
            self.attempts += 1
            if self.attempts == 1:
                raise CardUnpoweredError("transient unpowered")
            return super().connect(*args, **kwargs)

    backend = FlakyBackend()
    session = CardSession(backend, AppConfig(retries=1))
    session.connect()
    assert backend.attempts == 2


def test_connect_retry_limit_is_respected() -> None:
    class DeadBackend(MockCardBackend):
        attempts = 0

        def connect(self, *args: object, **kwargs: object):  # type: ignore[no-untyped-def]
            self.attempts += 1
            raise CardUnpoweredError("still unpowered")

    backend = DeadBackend()
    session = CardSession(backend, AppConfig(retries=1))
    with pytest.raises(CardUnpoweredError):
        session.connect()
    assert backend.attempts == 2


def test_connection_context_manager() -> None:
    session, _ = make_session()
    with session as active:
        assert active.connected
    assert session.connected is False


def test_failed_select_does_not_change_selection_state() -> None:
    session, _ = make_session()
    session.connect()
    session.select_application(USIM_AID)
    session.select_file(0x6F46)
    assert session.selected_fid == "6F46"
    session.select_file(0x6F99)
    assert session.selected_fid == "6F46"
    assert session.current_application == USIM_AID


def test_selecting_mf_clears_application_state() -> None:
    session, _ = make_session()
    session.connect()
    session.select_application(USIM_AID)
    assert session.current_application == USIM_AID
    session.select_file(0x3F00)
    assert session.current_application is None
    assert session.selected_fid == "3F00"


def test_disconnect_clears_selection_and_application_state() -> None:
    session, _ = make_session()
    session.connect()
    session.select_application(USIM_AID)
    session.select_file(0x6F46)
    session.disconnect()
    assert session.current_application is None
    assert session.selected_fid is None


def test_communication_error_marks_session_disconnected() -> None:
    session, _ = make_session(transmit_error=CommunicationError("transport failed"))
    session.connect()
    with pytest.raises(CommunicationError):
        session.status()
    assert session.connected is False


def test_log_timing_is_recorded() -> None:
    session, _ = make_session(latency=0.005)
    session.connect()
    session.status()
    assert session.apdu_log[-1].elapsed_ms >= 4
