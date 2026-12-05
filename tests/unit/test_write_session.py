from __future__ import annotations

import pytest

from sim_analyzer.core.apdu import CommandAPDU, ResponseAPDU
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.raw_apdu import parse_raw_apdu
from sim_analyzer.core.write_authorization import WRITE_CONFIRMATION_PHRASE, WriteAuthorization
from sim_analyzer.exceptions import PolicyViolationError
from sim_analyzer.testing.mock_backend import MockCardBackend


def auth(**overrides: object) -> WriteAuthorization:
    values = {
        "enabled": True,
        "phrase": WRITE_CONFIRMATION_PHRASE,
        "operator_confirmed": True,
        "source": "cli",
    }
    values.update(overrides)
    return WriteAuthorization(**values)  # type: ignore[arg-type]


def make_session(backend: MockCardBackend | None = None) -> tuple[CardSession, MockCardBackend]:
    backend = backend or MockCardBackend()
    session = CardSession(backend)
    session.connect()
    return session, backend


def test_missing_write_authorization_sends_nothing() -> None:
    session, backend = make_session()
    before = len(backend.commands)
    with pytest.raises(PolicyViolationError):
        session.transmit_raw_authorized(parse_raw_apdu("00D6000002AABB"), None)
    assert len(backend.commands) == before


def test_wrong_write_authorization_sends_nothing() -> None:
    session, backend = make_session()
    before = len(backend.commands)
    with pytest.raises(PolicyViolationError):
        session.transmit_raw_authorized(
            parse_raw_apdu("00D6000002AABB"), auth(phrase="yes")
        )
    assert len(backend.commands) == before


def test_authorized_write_is_sent_once_and_logged_as_write() -> None:
    session, backend = make_session()
    before = len(backend.commands)
    response = session.transmit_raw_authorized(
        parse_raw_apdu("00D6000002AABB"), auth()
    )
    assert response is not None
    assert len(backend.commands) == before + 1
    assert session.apdu_log[-1].write_class is True
    assert "unsafe-write" in session.apdu_log[-1].policy.lower()


def test_read_only_raw_apdu_does_not_need_write_authorization() -> None:
    session, _backend = make_session()
    response = session.transmit_raw_authorized(parse_raw_apdu("00B0000000"), None)
    assert response.status_word in (0x9000, 0x6985)
    assert session.apdu_log[-1].write_class is False


def test_raw_verify_payload_is_redacted_in_log() -> None:
    session, _ = make_session()
    session.transmit_raw_authorized(parse_raw_apdu("002000010431323334"), auth())
    logged = session.apdu_log[-1].command
    assert "31323334" not in logged
    assert "redacted" in logged.lower()


def test_raw_path_does_not_retry_6c() -> None:
    class WrongLengthBackend(MockCardBackend):
        def transmit(self, apdu: CommandAPDU) -> ResponseAPDU:
            self.commands.append(apdu)
            return ResponseAPDU(b"", 0x6C, 0x0A)

    session, backend = make_session(WrongLengthBackend())
    response = session.transmit_raw_authorized(
        parse_raw_apdu("00D6000002AABB"), auth()
    )
    assert response.status_word == 0x6C0A
    assert len(backend.commands) == 1


def test_raw_path_does_not_follow_get_response_by_default() -> None:
    class ChainingBackend(MockCardBackend):
        def transmit(self, apdu: CommandAPDU) -> ResponseAPDU:
            self.commands.append(apdu)
            return ResponseAPDU(b"", 0x61, 0x04)

    session, backend = make_session(ChainingBackend())
    response = session.transmit_raw_authorized(
        parse_raw_apdu("00D6000002AABB"), auth()
    )
    assert response.status_word == 0x6104
    assert len(backend.commands) == 1


def test_raw_path_can_opt_in_to_following() -> None:
    class ChainingBackend(MockCardBackend):
        def transmit(self, apdu: CommandAPDU) -> ResponseAPDU:
            self.commands.append(apdu)
            if apdu.ins == 0xC0:
                return ResponseAPDU(b"\x01\x02", 0x90, 0x00)
            return ResponseAPDU(b"", 0x61, 0x02)

    session, backend = make_session(ChainingBackend())
    response = session.transmit_raw_authorized(
        parse_raw_apdu("00D6000002AABB"), auth(), follow=True
    )
    assert response.status_word == 0x9000
    assert response.data == b"\x01\x02"
    assert [command.ins for command in backend.commands] == [0xD6, 0xC0]
