"""Deterministic PC/SC-free smart-card backend used by tests and demos."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from sim_analyzer.config import normalize_protocol
from sim_analyzer.core.apdu import CommandAPDU, ResponseAPDU
from sim_analyzer.core.fcp import parse_fcp
from sim_analyzer.exceptions import (
    CardRemovedError,
    CommunicationError,
    NoCardError,
    NoReaderError,
    SharingViolationError,
    UnsupportedFeatureError,
)
from sim_analyzer.models import ConnectionState, ReaderInfo

VERIFIED_ATR = bytes.fromhex("3B9F96801F878031E073FE211B674A4C7530370259BF")
VERIFIED_MF_FCP = bytes.fromhex(
    "622A8202782183023F00A509800171830400039E988A01058C04261A0000"
    "C60C90016083010183018183010A"
)

USIM_AID = "A0000000871002FFFFFFFF8907090000"
ISIM_AID = "A0000000871004FFFFFFFF8907090000"
ISD_AID = "A000000003000000"


@dataclass(slots=True)
class MockFile:
    fid: int
    name: str
    data: bytes | None = None
    records: list[bytes] = field(default_factory=list)
    record_length: int = 0
    structure: str = "transparent"
    fcp: bytes | None = None
    restricted: bool = False
    absent: bool = False


def _fcp(
    fid: int,
    *,
    size: int | None = None,
    structure: str = "transparent",
    record_length: int = 0,
    record_count: int = 0,
    lifecycle: int = 0x05,
) -> bytes:
    children = bytearray()
    if size is not None:
        children += b"\x80\x02" + size.to_bytes(2, "big")
    descriptor = {"transparent": 0x41, "linear_fixed": 0x42, "cyclic": 0x46, "df": 0x78}[structure]
    if structure == "df" or structure == "transparent":
        fd = bytes([descriptor, 0x21])
    else:
        fd = bytes([descriptor, 0x21]) + record_length.to_bytes(2, "big") + bytes([record_count])
    children += b"\x82" + bytes([len(fd)]) + fd
    children += b"\x83\x02" + fid.to_bytes(2, "big")
    children += b"\x8a\x01" + bytes([lifecycle])
    children += b"\x8c\x04\x00\x00\x00\x00"
    return b"\x62" + bytes([len(children)]) + bytes(children)


def _pnn_record(text: str | None, width: int = 48) -> bytes:
    if text is None:
        return b"\xFF" * width
    name = b"\x90" + text.encode("utf-16-be")
    record = b"\x43" + bytes([len(name)]) + name
    return record.ljust(width, b"\xFF")[:width]


def _encode_plmn(mcc: str, mnc: str) -> bytes:
    mcc = mcc.zfill(3)
    mnc = mnc.zfill(2)
    if len(mnc) == 2:
        mnc += "F"
    return bytes.fromhex(mcc[1] + mcc[0] + mnc[2] + mcc[2] + mnc[1] + mnc[0])


def _opl_record(mcc: str, mnc: str, pnn: int, width: int = 8) -> bytes:
    return _encode_plmn(mcc, mnc) + b"\x00\x00\xFF\xFE" + bytes([pnn])


class MockCardBackend:
    """A scripted card that behaves like a T=0 UICC at the APDU boundary."""

    def __init__(
        self,
        *,
        readers: list[ReaderInfo] | None = None,
        present: bool = True,
        remove_after: int | None = None,
        latency: float = 0.0,
        connect_error: Exception | None = None,
        transmit_error: Exception | None = None,
        atr: bytes = VERIFIED_ATR,
        require_adm: bool = False,
        adm: bytes = b"12345678",
    ) -> None:
        self._readers = (
            readers
            if readers is not None
            else [
                ReaderInfo(
                    index=0,
                    name="Alcor Micro AU9540 00 00 (mock)",
                    vendor="Alcor Micro",
                    product="AU9540",
                    usb_vid="058F",
                    usb_pid="9540",
                    card_present=present,
                )
            ]
        )
        self.present = present
        self.remove_after = remove_after
        self.latency = latency
        self.connect_error = connect_error
        self.transmit_error = transmit_error
        self.require_adm = require_adm
        self.adm = adm
        self.adm_verified = False
        self._atr = atr
        self.connected = False
        self.protocol = "T=0"
        self.share_mode = "shared"
        self.commands: list[CommandAPDU] = []
        self._pending: bytes | None = None
        self._current_app = "MF"
        self._selected: MockFile | None = None
        self._lock = threading.Lock()
        self.active_transmits = 0
        self.max_active_transmits = 0
        self.files = self._build_profile()

    def _build_profile(self) -> dict[str, dict[int, MockFile]]:
        mf = MockFile(0x3F00, "MF", structure="df", fcp=VERIFIED_MF_FCP)
        iccid = MockFile(
            0x2FE2,
            "EF.ICCID",
            data=bytes.fromhex("98681012345678901234"),
            fcp=_fcp(0x2FE2, size=10),
        )
        dir_records = [
            b"\x61" + bytes([len(bytes.fromhex(aid)) + 2]) + b"\x4F\x10" + bytes.fromhex(aid)
            for aid in (USIM_AID, ISIM_AID, ISD_AID)
        ]
        ef_dir = MockFile(
            0x2F00,
            "EF.DIR",
            records=dir_records,
            record_length=20,
            structure="linear_fixed",
            fcp=_fcp(0x2F00, structure="linear_fixed", record_length=20, record_count=3),
        )
        usim = {
            0xFF00: MockFile(0xFF00, "ADF.USIM", structure="df", fcp=_fcp(0xFF00, structure="df")),
            0x6F46: MockFile(
                0x6F46,
                "EF.SPN",
                data=b"\x01" + b"SHATEL mobile".ljust(16, b"\xff"),
                fcp=_fcp(0x6F46, size=17),
            ),
            0x6FAD: MockFile(0x6FAD, "EF.AD", data=bytes.fromhex("00000002"), fcp=_fcp(0x6FAD, size=4)),
            0x6F05: MockFile(0x6F05, "EF.LI", data=b"en", fcp=_fcp(0x6F05, size=2)),
            0x6F38: MockFile(
                0x6F38,
                "EF.UST",
                data=bytes.fromhex("FFFFFFFFFFFFFFFFFF03"),
                fcp=_fcp(0x6F38, size=10),
            ),
            0x6F56: MockFile(
                0x6F56,
                "EF.EST",
                data=bytes.fromhex("FFFFFFFFFFFFFFFF01"),
                fcp=_fcp(0x6F56, size=9),
            ),
            0x6FC5: MockFile(
                0x6FC5,
                "EF.PNN",
                records=[
                    _pnn_record("smart SHATELmobile+"),
                    _pnn_record("smart SHATELmobile"),
                    _pnn_record("smart Shatel Mobile"),
                ]
                + [_pnn_record(None)] * 7,
                record_length=48,
                structure="linear_fixed",
                fcp=_fcp(0x6FC5, structure="linear_fixed", record_length=48, record_count=10),
            ),
            0x6FC6: MockFile(
                0x6FC6,
                "EF.OPL",
                records=[
                    _opl_record("432", "20", 1),
                    _opl_record("432", "11", 2),
                    _opl_record("432", "35", 3),
                ]
                + [b"\xFF" * 8] * 7,
                record_length=8,
                structure="linear_fixed",
                fcp=_fcp(0x6FC6, structure="linear_fixed", record_length=8, record_count=10),
            ),
            0x6FCD: MockFile(
                0x6FCD,
                "EF.SPDI",
                data=bytes.fromhex("A30B800934F28034F20234F210" + "FF" * 16),
                fcp=_fcp(0x6FCD, size=29),
            ),
            0x6F60: MockFile(
                0x6F60,
                "EF.PLMNwAcT",
                records=[b"\xFF" * 5] * 20,
                record_length=5,
                structure="linear_fixed",
                fcp=_fcp(0x6F60, structure="linear_fixed", record_length=5, record_count=20),
            ),
            0x6F61: MockFile(
                0x6F61,
                "EF.HPLMNwAcT",
                records=[b"\xFF" * 5] * 20,
                record_length=5,
                structure="linear_fixed",
                fcp=_fcp(0x6F61, structure="linear_fixed", record_length=5, record_count=20),
            ),
            0x6F62: MockFile(
                0x6F62,
                "EF.OPLMNwAcT",
                records=[b"\xFF" * 5] * 20,
                record_length=5,
                structure="linear_fixed",
                fcp=_fcp(0x6F62, structure="linear_fixed", record_length=5, record_count=20),
            ),
            0x6F7B: MockFile(
                0x6F7B,
                "EF.EHPLMN",
                records=[bytes.fromhex("34F202")] + [b"\xFF" * 3] * 9,
                record_length=3,
                structure="linear_fixed",
                fcp=_fcp(0x6F7B, structure="linear_fixed", record_length=3, record_count=10),
            ),
            0x6FDB: MockFile(0x6FDB, "EF.EHPLMNPI", data=b"\x00", fcp=_fcp(0x6FDB, size=1)),
        }
        isim = {
            0xFF01: MockFile(0xFF01, "ADF.ISIM", structure="df", fcp=_fcp(0xFF01, structure="df")),
            0x6F03: MockFile(
                0x6F03,
                "EF.DOMAIN",
                data=b"\x80\x21ims.mnc008.mcc432.3gppnetwork.org",
                fcp=_fcp(0x6F03, size=35),
            ),
            0x6F07: MockFile(0x6F07, "EF.IST", data=b"\x01", fcp=_fcp(0x6F07, size=1)),
            0x6F09: MockFile(0x6F09, "EF.P-CSCF", data=b"\xFF", fcp=_fcp(0x6F09, size=1)),
        }
        return {"MF": {0x3F00: mf, 0x2FE2: iccid, 0x2F00: ef_dir}, "USIM": usim, "ISIM": isim}

    @property
    def atr(self) -> bytes:
        return self._atr

    def list_readers(self) -> list[ReaderInfo]:
        return [reader.model_copy(deep=True) for reader in self._readers]

    def connect(
        self,
        reader: str | int | None = None,
        protocol: str = "auto",
        mode: str = "shared",
        *,
        reset: bool = False,
    ) -> ReaderInfo:
        if self.connect_error:
            raise self.connect_error
        if not self._readers:
            raise NoReaderError("No PC/SC reader is available")
        if not self.present:
            raise NoCardError("No card is present in the reader")
        self.protocol = normalize_protocol(protocol)
        if self.protocol == "auto":
            self.protocol = "T=0"
        self.share_mode = mode
        self.last_reset = reset
        self.adm_verified = False
        self.connected = True
        self._current_app = "MF"
        self._selected = None
        self._pending = None
        return self._readers[0].model_copy(
            update={
                "card_present": True,
                "protocol": self.protocol,
                "atr": self._atr.hex().upper(),
                "state": ConnectionState.CONNECTED,
            }
        )

    def reconnect(self) -> ReaderInfo:
        self.connected = False
        return self.connect(
            protocol=self.protocol,
            mode=self.share_mode,
            reset=getattr(self, "last_reset", False),
        )

    def disconnect(self) -> None:
        self.connected = False
        self._pending = None
        self._selected = None

    def _app_name_for_aid(self, aid: str) -> str:
        if aid == USIM_AID:
            return "USIM"
        if aid == ISIM_AID:
            return "ISIM"
        if aid == ISD_AID:
            return "ISD"
        raise UnsupportedFeatureError(f"Unsupported mock AID {aid}")

    def transmit(self, apdu: CommandAPDU) -> ResponseAPDU:
        with self._lock:
            self.active_transmits += 1
            self.max_active_transmits = max(self.max_active_transmits, self.active_transmits)
        try:
            if self.latency:
                time.sleep(self.latency)
            if not self.connected or not self.present:
                raise CardRemovedError("Card removed during communication")
            if self.transmit_error:
                raise self.transmit_error
            if self.remove_after is not None and len(self.commands) >= self.remove_after:
                self.present = False
                self.connected = False
                raise CardRemovedError("Card removed during communication")
            self.commands.append(apdu)
            return self._route(apdu)
        finally:
            with self._lock:
                self.active_transmits -= 1

    def _route(self, apdu: CommandAPDU) -> ResponseAPDU:
        if apdu.ins == 0x20:
            candidate = apdu.data.rstrip(b"\xff")
            if candidate == self.adm:
                self.adm_verified = True
                return ResponseAPDU(b"", 0x90, 0x00)
            return ResponseAPDU(b"", 0x63, 0xC3)
        if (
            self.require_adm
            and apdu.ins in {0xD6, 0xDC, 0xE0, 0xE4}
            and not self.adm_verified
        ):
            return ResponseAPDU(b"", 0x69, 0x82)
        if apdu.ins == 0xA4:
            return self._select(apdu)
        if apdu.ins == 0xC0:
            if self._pending is None:
                return ResponseAPDU(b"", 0x69, 0x85)
            data, self._pending = self._pending, None
            return ResponseAPDU(data, 0x90, 0x00)
        if apdu.ins == 0xF2:
            if self._selected is None:
                return ResponseAPDU(b"", 0x69, 0x85)
            return ResponseAPDU(self._selected.fcp or b"", 0x90, 0x00)
        if apdu.ins == 0xB0:
            return self._read_binary(apdu)
        if apdu.ins == 0xB2:
            return self._read_record(apdu)
        if apdu.ins == 0xD6:
            return self._update_binary(apdu)
        if apdu.ins == 0xDC:
            return self._update_record(apdu)
        if apdu.ins == 0xE0:
            return self._create_file(apdu)
        if apdu.ins == 0xE4:
            return self._delete_file(apdu)
        return ResponseAPDU(b"", 0x6D, 0x00)

    def _update_binary(self, apdu: CommandAPDU) -> ResponseAPDU:
        if self._selected is None or self._selected.data is None:
            return ResponseAPDU(b"", 0x69, 0x85)
        offset = ((apdu.p1 & 0x7F) << 8) | apdu.p2
        end = offset + len(apdu.data)
        if end > len(self._selected.data):
            return ResponseAPDU(b"", 0x6A, 0x84)
        self._selected.data = (
            self._selected.data[:offset] + apdu.data + self._selected.data[end:]
        )
        return ResponseAPDU(b"", 0x90, 0x00)

    def _update_record(self, apdu: CommandAPDU) -> ResponseAPDU:
        if self._selected is None:
            return ResponseAPDU(b"", 0x69, 0x85)
        record = apdu.p1
        if not 1 <= record <= len(self._selected.records):
            return ResponseAPDU(b"", 0x6A, 0x83)
        self._selected.records[record - 1] = apdu.data
        return ResponseAPDU(b"", 0x90, 0x00)

    def _create_file(self, apdu: CommandAPDU) -> ResponseAPDU:
        try:
            fcp = parse_fcp(apdu.data)
            fid = int(fcp.file_id or "0000", 16)
        except Exception:
            return ResponseAPDU(b"", 0x6A, 0x80)
        if fid == 0:
            return ResponseAPDU(b"", 0x6A, 0x80)
        current = self.files.setdefault(self._current_app, {})
        if fid in current:
            return ResponseAPDU(b"", 0x6A, 0x89)
        fcp_bytes = apdu.data
        if fcp.structure == "linear_fixed":
            count = fcp.record_count or 1
            length = fcp.record_length or 1
            records = [b"\xff" * length for _ in range(count)]
            mock_file = MockFile(
                fid,
                f"EF.{fid:04X}",
                records=records,
                record_length=length,
                structure="linear_fixed",
                fcp=fcp_bytes,
            )
        else:
            size = fcp.size or 0
            mock_file = MockFile(
                fid,
                f"EF.{fid:04X}",
                data=b"\x00" * size,
                fcp=fcp_bytes,
            )
        current[fid] = mock_file
        self._selected = mock_file
        return ResponseAPDU(b"", 0x90, 0x00)

    def _delete_file(self, apdu: CommandAPDU) -> ResponseAPDU:
        fid = int.from_bytes(apdu.data, "big")
        current = self.files.get(self._current_app, {})
        if fid not in current:
            return ResponseAPDU(b"", 0x6A, 0x82)
        del current[fid]
        if self._selected is not None and self._selected.fid == fid:
            self._selected = None
        return ResponseAPDU(b"", 0x90, 0x00)

    def _select(self, apdu: CommandAPDU) -> ResponseAPDU:
        if apdu.p1 == 0x04:
            aid = apdu.data.hex().upper()
            try:
                self._current_app = self._app_name_for_aid(aid)
            except UnsupportedFeatureError:
                return ResponseAPDU(b"", 0x6A, 0x82)
            df_fid = 0xFF00 if self._current_app == "USIM" else 0xFF01
            self._selected = self.files.get(self._current_app, {}).get(df_fid)
            fcp: bytes = self._selected.fcp if self._selected and self._selected.fcp else b""
            self._pending = fcp
            return ResponseAPDU(b"", 0x61, len(fcp))
        fid = int.from_bytes(apdu.data, "big")
        if fid == 0x3F00:
            self._current_app = "MF"
        current = self.files.get(self._current_app, {})
        target = current.get(fid)
        if target is None or target.absent:
            return ResponseAPDU(b"", 0x6A, 0x82)
        if target.restricted:
            return ResponseAPDU(b"", 0x69, 0x82)
        self._selected = target
        fcp = target.fcp or b""
        self._pending = fcp
        return ResponseAPDU(b"", 0x61, len(fcp))

    def _read_binary(self, apdu: CommandAPDU) -> ResponseAPDU:
        if self._selected is None or self._selected.data is None:
            return ResponseAPDU(b"", 0x69, 0x85)
        offset = ((apdu.p1 & 0x7F) << 8) | apdu.p2
        length = apdu.le if apdu.le not in (None, 0) else 256
        if offset >= len(self._selected.data):
            return ResponseAPDU(b"", 0x62, 0x82)
        end = min(offset + length, len(self._selected.data))
        return ResponseAPDU(self._selected.data[offset:end], 0x90, 0x00)

    def _read_record(self, apdu: CommandAPDU) -> ResponseAPDU:
        if self._selected is None or not self._selected.records:
            return ResponseAPDU(b"", 0x69, 0x85)
        record = apdu.p1
        if not 1 <= record <= len(self._selected.records):
            return ResponseAPDU(b"", 0x6A, 0x83)
        data = self._selected.records[record - 1]
        length = apdu.le if apdu.le not in (None, 0) else 256
        return ResponseAPDU(data[:length], 0x90, 0x00)

    def sharing_failure(self) -> None:
        raise SharingViolationError("Sharing violation (0x8010000B)", scard_code=0x8010000B)

    def communication_failure(self) -> None:
        raise CommunicationError("Mock communication failure")
