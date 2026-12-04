from __future__ import annotations

import pytest

from sim_analyzer.core.apdu import CommandAPDU
from sim_analyzer.core.policy import APDUPolicy
from sim_analyzer.exceptions import PolicyViolationError

ALLOWED = [
    CommandAPDU.select_file(0x3F00),
    CommandAPDU.select_application("A0000000871002FFFFFFFF8907090000"),
    CommandAPDU.get_response(0x2C),
    CommandAPDU.read_binary(0, 0x20),
    CommandAPDU.read_record(1, 0x20),
    CommandAPDU.status(),
]

FORBIDDEN = [
    CommandAPDU(0x00, 0xD6, 0x00, 0x00, b"\x00\x01"),  # UPDATE BINARY
    CommandAPDU(0x00, 0xDC, 0x01, 0x04, b"\x00\x01"),  # UPDATE RECORD
    CommandAPDU(0x00, 0x44, 0x00, 0x00, b"\x3F\x00"),  # DELETE FILE
    CommandAPDU(0x00, 0xE2, 0x00, 0x00, b"\x00"),  # APPEND/STORE
    CommandAPDU(0x00, 0x20, 0x00, 0x01, b"\xFF"),  # VERIFY
    CommandAPDU(0x00, 0x24, 0x00, 0x01, b"\xFF"),  # CHANGE REFERENCE DATA
    CommandAPDU(0x00, 0x88, 0x00, 0x00, b"\x00"),  # INTERNAL AUTHENTICATE
    CommandAPDU(0x00, 0x82, 0x00, 0x00, b"\x00"),  # EXTERNAL AUTHENTICATE
    CommandAPDU(0x00, 0x70, 0x00, 0x00, b"\x00"),  # MANAGE CHANNEL
    CommandAPDU(0x00, 0xCA, 0x00, 0x00),  # GET DATA (not needed by v1)
]


@pytest.mark.parametrize("apdu", ALLOWED)
def test_allowed_read_commands(apdu: CommandAPDU) -> None:
    decision = APDUPolicy().authorize(apdu)
    assert decision.allowed is True


@pytest.mark.parametrize("apdu", FORBIDDEN)
def test_forbidden_mutating_or_auth_commands(apdu: CommandAPDU) -> None:
    with pytest.raises(PolicyViolationError):
        APDUPolicy().authorize(apdu)


def test_mutating_class_is_rejected_even_for_read_ins() -> None:
    with pytest.raises(PolicyViolationError, match="class"):
        APDUPolicy().authorize(CommandAPDU(0x84, 0xB0, 0, 0, le=16))


def test_select_p2_scope_is_restricted() -> None:
    with pytest.raises(PolicyViolationError):
        APDUPolicy().authorize(CommandAPDU(0x00, 0xA4, 0x00, 0x02, b"\x3F\x00"))


def test_policy_describes_decision() -> None:
    decision = APDUPolicy().authorize(CommandAPDU.read_binary(0, 16))
    assert decision.ins_name == "READ BINARY"
    assert decision.cla_name == "ISO"
    assert "read" in decision.reason.lower()
