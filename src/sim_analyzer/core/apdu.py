from __future__ import annotations

from dataclasses import dataclass
from typing import Self

from sim_analyzer.core.status_words import StatusWordInfo, decode_status_word, ensure_response_tuple
from sim_analyzer.exceptions import MalformedDataError


@dataclass(frozen=True, slots=True)
class CommandAPDU:
    """Structured ISO/IEC 7816-4 command APDU."""

    cla: int
    ins: int
    p1: int
    p2: int
    data: bytes = b""
    le: int | None = None
    extended: bool = False

    def __post_init__(self) -> None:
        for name, value in (("CLA", self.cla), ("INS", self.ins), ("P1", self.p1), ("P2", self.p2)):
            if not isinstance(value, int) or not 0 <= value <= 0xFF:
                raise ValueError(f"{name} must be an integer in 0x00..0xFF")
        if not isinstance(self.data, (bytes, bytearray)):
            raise ValueError("APDU data must be bytes")
        object.__setattr__(self, "data", bytes(self.data))
        if len(self.data) > 0xFFFF:
            raise ValueError("APDU data exceeds 65535 bytes")
        if self.le is not None and not 0 <= self.le <= 0x10000:
            raise ValueError("Le must be in 0..65536")

    @property
    def lc(self) -> int | None:
        return len(self.data) if self.data else None

    def to_bytes(self) -> bytes:
        header = bytes((self.cla, self.ins, self.p1, self.p2))
        if self.extended:
            return self._encode_extended(header)
        return self._encode_short(header)

    def _encode_short(self, header: bytes) -> bytes:
        if len(self.data) > 0xFF:
            raise ValueError("Short APDU cannot carry more than 255 data bytes")
        if not self.data:
            if self.le is None:
                return header
            return header + self._le_short()
        body = bytes((len(self.data),)) + self.data
        if self.le is not None:
            body += self._le_short()
        return header + body

    def _encode_extended(self, header: bytes) -> bytes:
        lc = len(self.data)
        if self.data:
            body = b"\x00" + lc.to_bytes(2, "big") + self.data
            if self.le is not None:
                body += self._le_extended()
            return header + body
        if self.le is None:
            return header + b"\x00\x00\x00"
        return header + b"\x00\x00\x00" + self._le_extended()

    def _le_short(self) -> bytes:
        assert self.le is not None
        return bytes((0 if self.le in (0, 256) else self.le,))

    def _le_extended(self) -> bytes:
        assert self.le is not None
        return (0 if self.le == 0x10000 else self.le).to_bytes(2, "big")

    def hex(self) -> str:
        return self.to_bytes().hex().upper()

    @classmethod
    def select_file(cls, fid: int | str) -> Self:
        value = int(fid, 16) if isinstance(fid, str) else fid
        return cls(0x00, 0xA4, 0x00, 0x04, value.to_bytes(2, "big"))

    @classmethod
    def select_application(cls, aid: str | bytes) -> Self:
        value = bytes.fromhex(aid) if isinstance(aid, str) else aid
        if not 5 <= len(value) <= 16:
            raise ValueError("AID must be 5..16 bytes")
        return cls(0x00, 0xA4, 0x04, 0x00, value)

    @classmethod
    def get_response(cls, length: int = 0x100) -> Self:
        return cls(0x00, 0xC0, 0x00, 0x00, le=length)

    @classmethod
    def read_binary(cls, offset: int = 0, length: int = 0x100) -> Self:
        if not 0 <= offset <= 0x7FFF:
            raise ValueError("READ BINARY offset must be 0..32767")
        return cls(0x00, 0xB0, (offset >> 8) & 0x7F, offset & 0xFF, le=length)

    @classmethod
    def read_record(cls, record: int, length: int = 0x100, sfi: int = 0x00) -> Self:
        if not 1 <= record <= 0xFE:
            raise ValueError("Record number must be 1..254")
        if not 0 <= sfi <= 0x1F:
            raise ValueError("Short file identifier must be 0..31")
        return cls(0x00, 0xB2, record, (sfi << 3) | 0x04, le=length)

    @classmethod
    def status(cls) -> Self:
        return cls(0x00, 0xF2, 0x00, 0x00)


@dataclass(frozen=True, slots=True)
class ResponseAPDU:
    data: bytes
    sw1: int
    sw2: int

    @classmethod
    def from_tuple(
        cls,
        response: tuple[bytes, int, int] | bytes,
        sw1: int | None = None,
        sw2: int | None = None,
    ) -> Self:
        """Accept either PySCard's tuple or the three unpacked values."""

        if sw1 is not None or sw2 is not None:
            response = (response, sw1, sw2)  # type: ignore[assignment]
        try:
            data, first_sw, second_sw = ensure_response_tuple(response)
        except MalformedDataError:
            raise
        except Exception as exc:  # pragma: no cover - defensive conversion
            raise MalformedDataError(f"Invalid APDU response: {exc}") from exc
        return cls(data, first_sw, second_sw)

    @property
    def status_word(self) -> int:
        return (self.sw1 << 8) | self.sw2

    @property
    def sw_hex(self) -> str:
        return f"{self.status_word:04X}"

    @property
    def info(self) -> StatusWordInfo:
        return decode_status_word(self.status_word)

    @property
    def is_success(self) -> bool:
        return self.status_word == 0x9000

    @property
    def needs_get_response(self) -> bool:
        return self.info.needs_get_response

    @property
    def remaining_length(self) -> int | None:
        return self.info.remaining_length

    @property
    def needs_le_correction(self) -> bool:
        return self.info.corrected_le is not None

    @property
    def corrected_le(self) -> int | None:
        return self.info.corrected_le

    @property
    def raw(self) -> bytes:
        return self.data

    def hex(self) -> str:
        return self.data.hex().upper()
