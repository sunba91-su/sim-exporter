from __future__ import annotations

import threading
import time
from dataclasses import replace
from typing import Literal, Self, overload

from sim_analyzer.config import AppConfig
from sim_analyzer.core.apdu import CommandAPDU, ResponseAPDU
from sim_analyzer.core.backend import CardBackend
from sim_analyzer.core.fcp import parse_fcp
from sim_analyzer.core.policy import APDUPolicy, PolicyDecision, UnsafeAPDUPolicy
from sim_analyzer.core.raw_apdu import (
    CREDENTIAL_INS,
    is_read_only_apdu,
    sanitize_raw_apdu,
)
from sim_analyzer.core.write_authorization import WriteAuthorization
from sim_analyzer.exceptions import (
    CardRemovedError,
    CardUnpoweredError,
    CommunicationError,
    SCAError,
)
from sim_analyzer.models import ApduLogEntry, FcpInfo, ReaderInfo


class CardSession:
    """Serialized, policy-gated access to one card connection.

    A single re-entrant lock protects both APDU transmission and card
    selection state. Concurrent TUI workers therefore cannot interleave a
    SELECT with a READ from another screen.
    """

    def __init__(
        self,
        backend: CardBackend,
        config: AppConfig | None = None,
        policy: APDUPolicy | None = None,
    ) -> None:
        self.backend = backend
        self.config = config or AppConfig()
        self.policy = policy or APDUPolicy()
        self.write_policy = UnsafeAPDUPolicy()
        self.lock = threading.RLock()
        self.connected = False
        self.reader_info: ReaderInfo | None = None
        self.apdu_log: list[ApduLogEntry] = []
        self._sequence = 0
        self._current_application: str | None = None
        self._selected_fid: str | None = None

    @property
    def atr(self) -> bytes:
        return self.backend.atr

    @property
    def atr_hex(self) -> str:
        return " ".join(f"{byte:02X}" for byte in self.atr)

    @property
    def current_application(self) -> str | None:
        return self._current_application

    @property
    def selected_fid(self) -> str | None:
        return self._selected_fid

    def list_readers(self) -> list[ReaderInfo]:
        return self.backend.list_readers()

    def connect(
        self,
        reader: str | int | None = None,
        protocol: str | None = None,
        mode: str | None = None,
    ) -> ReaderInfo:
        with self.lock:
            self._current_application = None
            self._selected_fid = None
            attempts = self.config.retries + 1
            last_error: SCAError | None = None
            for attempt in range(attempts):
                try:
                    info = self.backend.connect(
                        self.config.reader if reader is None else reader,
                        protocol or self.config.protocol,
                        mode or self.config.share_mode,
                        reset=self.config.reset_card,
                    )
                except (CardUnpoweredError, CommunicationError) as exc:
                    last_error = exc
                    if attempt + 1 < attempts:
                        time.sleep(0.05 * (attempt + 1))
                        continue
                    raise
                self.reader_info = info
                self.connected = True
                return info
            assert last_error is not None
            raise last_error

    def disconnect(self) -> None:
        with self.lock:
            self.backend.disconnect()
            self.connected = False
            self._current_application = None
            self._selected_fid = None

    def transmit(self, apdu: CommandAPDU, *, collect: bool = True) -> ResponseAPDU:
        with self.lock:
            return self._transmit_locked(apdu, collect=collect)

    def transmit_raw_authorized(
        self,
        apdu: CommandAPDU,
        authorization: WriteAuthorization | None,
        *,
        follow: bool = False,
    ) -> ResponseAPDU:
        """Send one raw APDU with deliberate one-shot semantics.

        No automatic 6C retry is performed. GET RESPONSE following is opt-in.
        Read-only APDUs bypass the write gates but remain under the read policy.
        """

        with self.lock:
            write_class = not is_read_only_apdu(apdu)
            effective = authorization if authorization is not None else WriteAuthorization()
            if write_class:
                self.write_policy.authorize(apdu, effective)
            response = self._invoke(
                apdu,
                write_authorization=effective if write_class else None,
            )
            if not follow:
                return response
            data = bytearray(response.data)
            current = response
            hops = 0
            while current.needs_get_response and hops < 16:
                get_response = CommandAPDU(
                    cla=0x00,
                    ins=0xC0,
                    p1=0x00,
                    p2=0x00,
                    le=current.remaining_length or 0x100,
                )
                current = self._invoke(get_response)
                data.extend(current.data)
                hops += 1
            return ResponseAPDU(bytes(data), current.sw1, current.sw2)

    def _transmit_locked(self, apdu: CommandAPDU, *, collect: bool) -> ResponseAPDU:
        response = self._invoke(apdu)
        if response.needs_le_correction:
            corrected = replace(apdu, le=response.corrected_le)
            response = self._invoke(corrected)
        if not collect:
            return response
        data = bytearray(response.data)
        current = response
        hops = 0
        while current.needs_get_response and hops < 16:
            cls = apdu.cla if current.sw1 == 0x61 else 0x00
            get_response = CommandAPDU(
                cla=cls,
                ins=0xC0,
                p1=0x00,
                p2=0x00,
                le=current.remaining_length or 0x100,
            )
            current = self._invoke(get_response)
            data.extend(current.data)
            hops += 1
        if hops == 16 and current.needs_get_response:
            raise SCAError("GET RESPONSE chain exceeded 16 iterations")
        return ResponseAPDU(bytes(data), current.sw1, current.sw2)

    def _invoke(
        self,
        apdu: CommandAPDU,
        *,
        write_authorization: WriteAuthorization | None = None,
    ) -> ResponseAPDU:
        if write_authorization is not None:
            decision: PolicyDecision = self.write_policy.authorize(apdu, write_authorization)
        else:
            decision = self.policy.authorize(apdu)
        self._sequence += 1
        started = time.perf_counter()
        try:
            response = self.backend.transmit(apdu)
        except SCAError as exc:
            if isinstance(
                exc,
                (CardRemovedError, CardUnpoweredError, CommunicationError),
            ):
                self.connected = False
            raise
        elapsed = (time.perf_counter() - started) * 1000
        self.apdu_log.append(
            ApduLogEntry(
                sequence=self._sequence,
                command=(
                    sanitize_raw_apdu(apdu)
                    if write_authorization is not None
                    else apdu.hex()
                ),
                response=(
                    "<response redacted>"
                    if write_authorization is not None and apdu.ins in CREDENTIAL_INS
                    else response.hex()
                ),
                status_word=response.sw_hex,
                status_meaning=response.info.meaning,
                elapsed_ms=round(elapsed, 3),
                policy=decision.reason,
                write_class=write_authorization is not None,
            )
        )
        return response

    @overload
    def select_file(
        self, fid: int | str, *, parse: Literal[False] = False
    ) -> ResponseAPDU: ...

    @overload
    def select_file(self, fid: int | str, *, parse: Literal[True]) -> FcpInfo | None: ...

    def select_file(
        self, fid: int | str, *, parse: bool = False
    ) -> ResponseAPDU | FcpInfo | None:
        response = self.transmit(CommandAPDU.select_file(fid))
        numeric_fid = int(fid, 16) if isinstance(fid, str) else fid
        if response.is_success:
            self._selected_fid = f"{numeric_fid:04X}"
            if numeric_fid == 0x3F00:
                self._current_application = None
        if not parse:
            return response
        if not response.data:
            return None
        return parse_fcp(response.data)

    @overload
    def select_application(
        self, aid: str | bytes, *, parse: Literal[False] = False
    ) -> ResponseAPDU: ...

    @overload
    def select_application(
        self, aid: str | bytes, *, parse: Literal[True]
    ) -> FcpInfo | None: ...

    def select_application(
        self, aid: str | bytes, *, parse: bool = False
    ) -> ResponseAPDU | FcpInfo | None:
        response = self.transmit(CommandAPDU.select_application(aid))
        if response.is_success:
            self._current_application = (
                aid.hex().upper() if isinstance(aid, bytes) else aid.upper()
            )
            self._selected_fid = None
        if not parse:
            return response
        if not response.data:
            return None
        return parse_fcp(response.data)

    def get_response(self, length: int = 0x100) -> ResponseAPDU:
        return self.transmit(CommandAPDU.get_response(length))

    def read_binary(self, offset: int = 0, length: int = 0x100) -> ResponseAPDU:
        return self.transmit(CommandAPDU.read_binary(offset, length))

    def read_record(self, record: int, length: int = 0x100, sfi: int = 0) -> ResponseAPDU:
        return self.transmit(CommandAPDU.read_record(record, length, sfi))

    def status(self) -> ResponseAPDU:
        return self.transmit(CommandAPDU.status())

    def read_transparent(self, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            chunk = min(0x100, size - len(data))
            response = self.read_binary(len(data), chunk)
            if response.status_word == 0x6282:
                break
            if not response.is_success:
                raise SCAError(f"READ BINARY failed with SW {response.sw_hex}")
            if not response.data:
                break
            data.extend(response.data)
        return bytes(data)

    def __enter__(self) -> Self:
        if not self.connected:
            self.connect()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.disconnect()
