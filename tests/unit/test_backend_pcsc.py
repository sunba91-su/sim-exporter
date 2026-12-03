from __future__ import annotations

import pytest

import sim_analyzer.core.backend as backend_module
from sim_analyzer.core.apdu import CommandAPDU
from sim_analyzer.core.backend import PcscBackend
from sim_analyzer.exceptions import (
    CardRemovedError,
    CommunicationError,
    NoCardError,
    NoReaderError,
    SharingViolationError,
)
from sim_analyzer.models import ReaderInfo


class FakeConnection:
    def __init__(self, *, fail_connect: Exception | None = None, fail_transmit: Exception | None = None):
        self.fail_connect = fail_connect
        self.fail_transmit = fail_transmit
        self.connected = False
        self.protocol = 1
        self.commands: list[list[int]] = []
        self.connect_kwargs: dict[str, object] = {}

    def connect(self, **kwargs: object) -> None:
        if self.fail_connect:
            raise self.fail_connect
        self.connect_kwargs = kwargs
        self.connected = True

    def getATR(self) -> list[int]:
        return [0x3B, 0x00]

    def getProtocol(self) -> int:
        return self.protocol

    def transmit(self, command: list[int]) -> tuple[list[int], int, int]:
        if self.fail_transmit:
            raise self.fail_transmit
        self.commands.append(command)
        return [0x90], 0x90, 0x00

    def disconnect(self) -> None:
        self.connected = False


class FakeReader:
    def __init__(self, connection: FakeConnection) -> None:
        self.name = "Fake Reader 00 00"
        self.connection = connection

    def createConnection(self) -> FakeConnection:
        return self.connection


def test_list_readers_with_pcsc_status(monkeypatch: pytest.MonkeyPatch) -> None:
    from smartcard import scard

    monkeypatch.setattr(scard, "SCardEstablishContext", lambda scope: (0, 42))
    monkeypatch.setattr(scard, "SCardListReaders", lambda context, groups: (0, ["Fake Reader 00 00"]))
    monkeypatch.setattr(
        scard,
        "SCardGetStatusChange",
        lambda context, timeout, states: (
            0,
            [("Fake Reader 00 00", scard.SCARD_STATE_PRESENT, [0x3B, 0x9F])],
        ),
    )
    monkeypatch.setattr(scard, "SCardReleaseContext", lambda context: 0)
    monkeypatch.setattr(
        backend_module,
        "_usb_identity",
        lambda: ("058F", "9540", "EMV Smartcard Reader"),
    )
    readers = PcscBackend().list_readers()
    assert readers[0].card_present is True
    assert readers[0].usb_vid == "058F"
    assert readers[0].atr == "3B9F"


def test_list_readers_context_error(monkeypatch: pytest.MonkeyPatch) -> None:
    from smartcard import scard

    monkeypatch.setattr(scard, "SCardEstablishContext", lambda scope: (0x8010000B, 0))
    with pytest.raises(SharingViolationError):
        PcscBackend().list_readers()


def test_select_reader_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    from smartcard import System

    reader = FakeReader(FakeConnection())
    monkeypatch.setattr(System, "readers", lambda: [reader])
    backend = PcscBackend()
    assert backend._select_reader(None) is reader
    assert backend._select_reader(0) is reader
    assert backend._select_reader("Fake") is reader
    with pytest.raises(NoReaderError):
        backend._select_reader(3)
    with pytest.raises(NoReaderError):
        backend._select_reader("missing")
    monkeypatch.setattr(System, "readers", lambda: [])
    with pytest.raises(NoReaderError):
        backend._select_reader(None)


def test_connect_transmit_disconnect(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = FakeConnection()
    reader = FakeReader(connection)
    backend = PcscBackend()
    monkeypatch.setattr(backend, "_select_reader", lambda selector: reader)
    monkeypatch.setattr(
        backend,
        "list_readers",
        lambda: [ReaderInfo(index=0, name=reader.name, card_present=True)],
    )
    info = backend.connect(protocol="T=0", mode="exclusive")
    assert info.protocol == "T=0"
    response = backend.transmit(CommandAPDU.status())
    assert response.is_success
    assert connection.commands
    backend.disconnect()
    assert backend.connected is False
    backend.connect(protocol="auto")
    backend.reconnect()
    assert backend.connected is True


def test_connect_defaults_to_leave_card(monkeypatch: pytest.MonkeyPatch) -> None:
    from smartcard import scard

    connection = FakeConnection()
    backend = PcscBackend()
    monkeypatch.setattr(backend, "_select_reader", lambda selector: FakeReader(connection))
    monkeypatch.setattr(backend, "list_readers", lambda: [])
    backend.connect()
    assert connection.connect_kwargs["disposition"] == scard.SCARD_LEAVE_CARD


def test_connect_reset_is_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    from smartcard import scard

    connection = FakeConnection()
    backend = PcscBackend()
    monkeypatch.setattr(backend, "_select_reader", lambda selector: FakeReader(connection))
    monkeypatch.setattr(backend, "list_readers", lambda: [])
    backend.connect(reset=True)
    assert connection.connect_kwargs["disposition"] == scard.SCARD_RESET_CARD


def test_connect_failure_is_translated(monkeypatch: pytest.MonkeyPatch) -> None:
    error = Exception("Sharing violation. (0x8010000B)")
    error.hresult = 0x8010000B  # type: ignore[attr-defined]
    connection = FakeConnection(fail_connect=error)
    backend = PcscBackend()
    monkeypatch.setattr(backend, "_select_reader", lambda selector: FakeReader(connection))
    with pytest.raises(SharingViolationError):
        backend.connect()


def test_transmit_failure_marks_disconnected(monkeypatch: pytest.MonkeyPatch) -> None:
    error = Exception("Card removed")
    error.hresult = 0x80100069  # type: ignore[attr-defined]
    connection = FakeConnection(fail_transmit=error)
    backend = PcscBackend()
    monkeypatch.setattr(backend, "_select_reader", lambda selector: FakeReader(connection))
    monkeypatch.setattr(backend, "list_readers", lambda: [])
    backend.connect()
    with pytest.raises(CardRemovedError):
        backend.transmit(CommandAPDU.status())
    assert backend.connected is False


def test_transmit_without_connection() -> None:
    with pytest.raises(CardRemovedError):
        PcscBackend().transmit(CommandAPDU.status())


def test_unknown_protocol_label(monkeypatch: pytest.MonkeyPatch) -> None:
    connection = FakeConnection()
    connection.protocol = 9
    backend = PcscBackend()
    monkeypatch.setattr(backend, "_select_reader", lambda selector: FakeReader(connection))
    monkeypatch.setattr(backend, "list_readers", lambda: [])
    info = backend.connect()
    assert info.protocol == "unknown(9)"


def test_usb_identity_returns_tuple() -> None:
    identity = backend_module._usb_identity()
    assert len(identity) == 3


def test_translate_unknown_and_message_variants() -> None:
    assert isinstance(backend_module.translate_scard_error(0x12345678, "x"), CommunicationError)
    assert isinstance(backend_module.translate_scard_error(None, "NO SMART CARD"), NoCardError)
    assert isinstance(backend_module.translate_scard_error(None, "reader unavailable"), NoReaderError)
