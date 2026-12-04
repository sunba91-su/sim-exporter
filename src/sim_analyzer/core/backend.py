from __future__ import annotations

import contextlib
import re
from pathlib import Path
from typing import Any, Protocol

from sim_analyzer.core.apdu import CommandAPDU, ResponseAPDU
from sim_analyzer.core.status_words import ensure_response_tuple
from sim_analyzer.exceptions import (
    CardRemovedError,
    CardUnpoweredError,
    CommunicationError,
    NoCardError,
    NoReaderError,
    ProtocolMismatchError,
    SCAError,
    SharingViolationError,
)
from sim_analyzer.models import ConnectionState, ReaderInfo

SCARD_ERRORS: dict[int, tuple[type[SCAError], str]] = {
    0x8010000B: (SharingViolationError, "Reader/card is in use by another PC/SC client"),
    0x8010000C: (NoCardError, "No smart card is present"),
    0x8010000F: (ProtocolMismatchError, "Requested protocol is not supported by the card"),
    0x80100017: (NoReaderError, "The selected reader is unavailable"),
    0x80100009: (NoReaderError, "The selected reader is unknown"),
    0x80100069: (CardRemovedError, "The card was removed"),
    0x80100067: (CardUnpoweredError, "The card is unpowered"),
    0x8010000E: (CommunicationError, "The card is unsupported or mute"),
    0x80100066: (CommunicationError, "The card did not respond to reset"),
    0x80100068: (CommunicationError, "The card reset failed"),
}
_HEX_IN_MESSAGE = re.compile(r"0x([0-9A-Fa-f]{8})")


def translate_scard_error(code: int | None, message: str) -> SCAError:
    if code is None:
        match = _HEX_IN_MESSAGE.search(message)
        if match:
            code = int(match.group(1), 16)
    if code is not None and code in SCARD_ERRORS:
        error_type, hint = SCARD_ERRORS[code]
        return error_type(message, hint=hint, scard_code=code)
    lowered = message.lower()
    if "sharing violation" in lowered:
        return SharingViolationError(message, scard_code=code)
    if "no smart card" in lowered or "card absent" in lowered:
        return NoCardError(message, scard_code=code)
    if "removed" in lowered:
        return CardRemovedError(message, scard_code=code)
    if "unpowered" in lowered:
        return CardUnpoweredError(message, scard_code=code)
    if "protocol" in lowered and "mismatch" in lowered:
        return ProtocolMismatchError(message, scard_code=code)
    if "no reader" in lowered or ("reader" in lowered and "unavailable" in lowered):
        return NoReaderError(message, scard_code=code)
    return CommunicationError(message, scard_code=code)


def _usb_identity() -> tuple[str | None, str | None, str | None]:
    """Read AU9540 USB identity from sysfs when available (no subprocess)."""

    root = Path("/sys/bus/usb/devices")
    try:
        entries = root.iterdir()
    except OSError:
        return None, None, None
    for entry in entries:
        try:
            vid = (entry / "idVendor").read_text(encoding="ascii").strip()
            pid = (entry / "idProduct").read_text(encoding="ascii").strip()
            product = (entry / "product").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if vid.lower() == "058f" and pid == "9540":
            return vid.upper(), pid.upper(), product
    return None, None, None


class CardBackend(Protocol):
    @property
    def atr(self) -> bytes: ...

    def list_readers(self) -> list[ReaderInfo]: ...

    def connect(
        self,
        reader: str | int | None = None,
        protocol: str = "auto",
        mode: str = "shared",
        *,
        reset: bool = False,
    ) -> ReaderInfo: ...

    def transmit(self, apdu: CommandAPDU) -> ResponseAPDU: ...

    def disconnect(self) -> None: ...

    def reconnect(self) -> ReaderInfo: ...


class PcscBackend:
    """Thin, error-translating wrapper around PySCard/PCSC.

    PySCard is imported lazily so the package can be installed, imported, and
    tested on machines without a smart-card stack.
    """

    def __init__(self) -> None:
        self._connection: Any = None
        self._connected = False
        self._reader_name: str | None = None
        self._protocol = "auto"
        self._share_mode = "shared"
        self._reset = False
        self._atr = b""

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def atr(self) -> bytes:
        return self._atr

    def list_readers(self) -> list[ReaderInfo]:
        try:
            from smartcard import scard
        except Exception as exc:  # pragma: no cover - environment-specific
            raise NoReaderError(f"PySCard is unavailable: {exc}") from exc
        hresult, context = scard.SCardEstablishContext(scard.SCARD_SCOPE_USER)
        if hresult != scard.SCARD_S_SUCCESS:
            raise translate_scard_error(hresult, "Cannot establish PC/SC context")
        try:
            hresult, names = scard.SCardListReaders(context, [])
            if hresult != scard.SCARD_S_SUCCESS:
                raise translate_scard_error(hresult, "Cannot list PC/SC readers")
            states: dict[str, tuple[int, bytes]] = {}
            if names:
                query = [(name, scard.SCARD_STATE_UNAWARE) for name in names]
                hresult, reader_states = scard.SCardGetStatusChange(context, 0, query)
                if hresult == scard.SCARD_S_SUCCESS:
                    for name, state, atr in reader_states:
                        states[name] = (state, bytes(atr))
            vid, pid, product = _usb_identity()
            result: list[ReaderInfo] = []
            for index, name in enumerate(names):
                state, atr = states.get(name, (0, b""))
                present = bool(state & scard.SCARD_STATE_PRESENT) and not bool(
                    state & scard.SCARD_STATE_EMPTY
                )
                result.append(
                    ReaderInfo(
                        index=index,
                        name=name,
                        vendor="Alcor Micro" if vid else None,
                        product=product,
                        usb_vid=vid,
                        usb_pid=pid,
                        card_present=present,
                        atr=atr.hex().upper() if atr else None,
                        state=ConnectionState.AVAILABLE,
                    )
                )
            return result
        finally:
            scard.SCardReleaseContext(context)

    def _select_reader(self, selector: str | int | None) -> Any:
        from smartcard.System import readers as pcsc_readers

        available = list(pcsc_readers())
        if not available:
            raise NoReaderError("No PC/SC reader is connected")
        if selector is None:
            return available[0]
        if isinstance(selector, int) or str(selector).isdigit():
            index = int(selector)
            try:
                return available[index]
            except IndexError as exc:
                raise NoReaderError(f"Reader index {index} not found") from exc
        needle = str(selector).lower()
        for reader in available:
            if needle in reader.name.lower():
                return reader
        raise NoReaderError(f"No reader matching {selector!r}")

    def connect(
        self,
        reader: str | int | None = None,
        protocol: str = "auto",
        mode: str = "shared",
        *,
        reset: bool = False,
    ) -> ReaderInfo:
        try:
            from smartcard.CardConnection import CardConnection
            from smartcard.scard import (
                SCARD_LEAVE_CARD,
                SCARD_RESET_CARD,
                SCARD_SHARE_EXCLUSIVE,
                SCARD_SHARE_SHARED,
            )

            selected = self._select_reader(reader)
            self._reader_name = str(selected)
            self._protocol = protocol
            self._share_mode = mode
            self._reset = reset
            connection = selected.createConnection()
        except SCAError:
            raise
        except Exception as exc:
            raise translate_scard_error(getattr(exc, "hresult", None), str(exc)) from exc
        protocol_value = {
            "T=0": CardConnection.T0_protocol,
            "T=1": CardConnection.T1_protocol,
            "auto": CardConnection.T0_protocol | CardConnection.T1_protocol,
        }[protocol]
        share = SCARD_SHARE_EXCLUSIVE if mode == "exclusive" else SCARD_SHARE_SHARED
        try:
            connection.connect(
                protocol=protocol_value,
                mode=share,
                disposition=SCARD_RESET_CARD if reset else SCARD_LEAVE_CARD,
            )
            self._connection = connection
            self._connected = True
            self._atr = bytes(connection.getATR())
        except Exception as exc:
            raise translate_scard_error(getattr(exc, "hresult", None), str(exc)) from exc
        actual = connection.getProtocol()
        if actual == CardConnection.T0_protocol:
            protocol_label = "T=0"
        elif actual == CardConnection.T1_protocol:
            protocol_label = "T=1"
        else:
            protocol_label = f"unknown({actual})"
        reader_info = next(
            (info for info in self.list_readers() if info.name == self._reader_name),
            ReaderInfo(index=0, name=self._reader_name or "PC/SC reader", card_present=True),
        )
        return reader_info.model_copy(
            update={
                "card_present": True,
                "protocol": protocol_label,
                "atr": self._atr.hex().upper(),
                "state": ConnectionState.CONNECTED,
            }
        )

    def transmit(self, apdu: CommandAPDU) -> ResponseAPDU:
        if not self._connected or self._connection is None:
            raise CardRemovedError("Not connected to a card")
        try:
            raw = self._connection.transmit(list(apdu.to_bytes()))
            data, sw1, sw2 = ensure_response_tuple(raw)
            return ResponseAPDU(data, sw1, sw2)
        except SCAError:
            raise
        except Exception as exc:
            self._connected = False
            raise translate_scard_error(getattr(exc, "hresult", None), str(exc)) from exc

    def disconnect(self) -> None:
        if self._connection is not None:
            with contextlib.suppress(Exception):
                self._connection.disconnect()
        self._connection = None
        self._connected = False

    def reconnect(self) -> ReaderInfo:
        self.disconnect()
        return self.connect(
            self._reader_name,
            self._protocol,
            self._share_mode,
            reset=self._reset,
        )
