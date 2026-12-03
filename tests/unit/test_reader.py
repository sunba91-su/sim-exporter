from __future__ import annotations

import pytest
from tests.mocks.mock_backend import MockCardBackend

from sim_analyzer.core.backend import PcscBackend, translate_scard_error
from sim_analyzer.exceptions import (
    CardRemovedError,
    CardUnpoweredError,
    NoCardError,
    NoReaderError,
    ProtocolMismatchError,
    SharingViolationError,
)


def test_mock_lists_reader() -> None:
    backend = MockCardBackend()
    readers = backend.list_readers()
    assert len(readers) == 1
    assert "AU9540" in readers[0].name
    assert readers[0].usb_vid == "058F"


def test_connect_normalizes_t0_integer() -> None:
    backend = MockCardBackend()
    info = backend.connect(protocol=1)
    assert info.protocol == "T=0"
    assert info.card_present is True
    assert info.atr is not None


def test_connect_normalizes_t1_integer() -> None:
    backend = MockCardBackend()
    info = backend.connect(protocol=2)
    assert info.protocol == "T=1"


def test_no_reader() -> None:
    backend = MockCardBackend(readers=[])
    with pytest.raises(NoReaderError):
        backend.connect()


def test_no_card() -> None:
    backend = MockCardBackend(present=False)
    with pytest.raises(NoCardError):
        backend.connect()


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        (0x8010000B, SharingViolationError),
        (0x80100069, CardRemovedError),
        (0x80100067, CardUnpoweredError),
        (0x8010000F, ProtocolMismatchError),
        (0x80100017, NoReaderError),
        (0x8010000C, NoCardError),
    ],
)
def test_scard_error_translation(code: int, expected: type[Exception]) -> None:
    error = translate_scard_error(code, "simulated")
    assert isinstance(error, expected)


def test_scard_error_parses_message_hex() -> None:
    error = translate_scard_error(None, "Sharing violation. (0x8010000B)")
    assert isinstance(error, SharingViolationError)
    assert error.scard_code == 0x8010000B


def test_pcsc_backend_has_no_import_time_hardware_dependency() -> None:
    backend = PcscBackend()
    assert backend.connected is False
    assert hasattr(backend, "list_readers")
