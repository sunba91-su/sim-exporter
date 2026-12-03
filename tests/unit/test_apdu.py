from __future__ import annotations

import pytest

from sim_analyzer.core.apdu import CommandAPDU, ResponseAPDU
from sim_analyzer.exceptions import MalformedDataError


def test_verified_select_master_file_encoding() -> None:
    apdu = CommandAPDU(cla=0x00, ins=0xA4, p1=0x00, p2=0x04, data=bytes.fromhex("3F00"))
    assert apdu.to_bytes().hex().upper() == "00A40004023F00"
    assert apdu.lc == 2
    assert apdu.le is None


def test_verified_get_response_encoding() -> None:
    apdu = CommandAPDU(cla=0x00, ins=0xC0, p1=0x00, p2=0x00, le=0x2C)
    assert apdu.to_bytes().hex().upper() == "00C000002C"


def test_data_and_le_encoding() -> None:
    apdu = CommandAPDU(cla=0x00, ins=0xB0, p1=0x00, p2=0x00, data=b"\x01", le=16)
    assert apdu.to_bytes() == bytes.fromhex("00B00000010110")


def test_extended_encoding_for_large_data() -> None:
    data = bytes(range(256))
    apdu = CommandAPDU(cla=0x00, ins=0xB0, p1=0, p2=0, data=data, le=256, extended=True)
    encoded = apdu.to_bytes()
    assert encoded[:5] == bytes.fromhex("00B0000000")
    assert encoded[5:7] == b"\x01\x00"
    assert encoded[7:263] == data
    assert encoded[263:265] == b"\x01\x00"


@pytest.mark.parametrize("cla", [-1, 256])
def test_command_rejects_invalid_class(cla: int) -> None:
    with pytest.raises(ValueError):
        CommandAPDU(cla=cla, ins=0xA4, p1=0, p2=0)


def test_command_rejects_oversized_short_data() -> None:
    with pytest.raises(ValueError, match="Short APDU"):
        CommandAPDU(cla=0, ins=0xB0, p1=0, p2=0, data=bytes(256)).to_bytes()


def test_select_helpers() -> None:
    assert CommandAPDU.select_file(0x3F00).to_bytes() == bytes.fromhex("00A40004023F00")
    assert (
        CommandAPDU.select_application("A0000000871002FFFFFFFF8907090000").to_bytes()
        == bytes.fromhex("00A4040010A0000000871002FFFFFFFF8907090000")
    )
    assert CommandAPDU.read_binary(0, 0x2C).to_bytes() == bytes.fromhex("00B000002C")
    assert CommandAPDU.read_record(1, 0x1A).to_bytes() == bytes.fromhex("00B201041A")


def test_response_parsing_and_chaining() -> None:
    response = ResponseAPDU.from_tuple(bytes.fromhex("622A82027821"), 0x61, 0x2C)
    assert response.status_word == 0x612C
    assert response.needs_get_response is True
    assert response.remaining_length == 0x2C
    assert response.is_success is False
    assert response.raw.hex().upper() == "622A82027821"


def test_wrong_le_correction() -> None:
    response = ResponseAPDU(b"", 0x6C, 0x2C)
    assert response.needs_le_correction is True
    assert response.corrected_le == 0x2C


def test_malformed_tuple_rejected() -> None:
    with pytest.raises(MalformedDataError):
        ResponseAPDU.from_tuple(b"", 0x100, 0x00)
