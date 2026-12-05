from __future__ import annotations

from dataclasses import dataclass

from sim_analyzer.core.apdu import CommandAPDU
from sim_analyzer.core.write_authorization import WriteAuthorization
from sim_analyzer.exceptions import PolicyViolationError

CLA_NAMES = {0x00: "ISO", 0x80: "GSM", 0xA0: "GSM/3GPP"}
INS_NAMES = {
    0xA4: "SELECT",
    0xB0: "READ BINARY",
    0xB2: "READ RECORD",
    0xC0: "GET RESPONSE",
    0xF2: "STATUS",
}
ALLOWED_INS = frozenset(INS_NAMES)
DANGEROUS_INS = {
    0xD6: "UPDATE BINARY",
    0xDC: "UPDATE RECORD",
    0x44: "DELETE FILE",
    0xE2: "APPEND RECORD / STORE",
    0x20: "VERIFY",
    0x24: "CHANGE REFERENCE DATA",
    0x26: "DISABLE PIN",
    0x28: "ENABLE PIN",
    0x88: "INTERNAL AUTHENTICATE",
    0x82: "EXTERNAL AUTHENTICATE",
    0x84: "GET CHALLENGE",
    0x70: "MANAGE CHANNEL",
    0xCA: "GET DATA",
    0xD0: "PUT KEY",
    0xD2: "STORE DATA",
    0xE6: "TERMINATE DF",
    0xE8: "TERMINATE EF",
}


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    allowed: bool
    ins_name: str
    cla_name: str
    reason: str


class APDUPolicy:
    """Allowlist policy enforced immediately before bytes reach the card.

    Version 1 has no write path. Even if a caller constructs a mutating APDU,
    this gate rejects it before the backend sees it.
    """

    def __init__(self, *, allowed_classes: tuple[int, ...] = (0x00, 0x80, 0xA0)) -> None:
        self.allowed_classes = frozenset(allowed_classes)

    def authorize(self, apdu: CommandAPDU) -> PolicyDecision:
        cla_name = CLA_NAMES.get(apdu.cla, f"UNKNOWN(0x{apdu.cla:02X})")
        ins_name = INS_NAMES.get(apdu.ins) or DANGEROUS_INS.get(
            apdu.ins, f"UNKNOWN(0x{apdu.ins:02X})"
        )
        if apdu.cla not in self.allowed_classes:
            raise PolicyViolationError(
                f"APDU class 0x{apdu.cla:02X} is not permitted by the read-only policy",
                hint="SCA v1 permits only ISO/GSM read classes.",
            )
        if apdu.ins in DANGEROUS_INS:
            raise PolicyViolationError(
                f"{DANGEROUS_INS[apdu.ins]} is a mutating, credential, or authentication command; "
                "SCA v1 is read-only",
                hint="No write/authentication operation is available in production mode.",
            )
        if apdu.ins not in ALLOWED_INS:
            raise PolicyViolationError(
                f"Instruction 0x{apdu.ins:02X} is not on the read-only allowlist"
            )
        if apdu.ins == 0xA4:
            file_select = apdu.p1 == 0x00 and apdu.p2 in (0x00, 0x04, 0x0C)
            aid_select = apdu.p1 == 0x04 and apdu.p2 == 0x00
            if not (file_select or aid_select):
                raise PolicyViolationError(
                    "Only SELECT by file ID (P1=00, P2=00/04/0C) or AID (P1=04, P2=00) is allowed"
                )
        elif apdu.ins == 0xC0:
            if apdu.p1 != 0x00 or apdu.p2 != 0x00:
                raise PolicyViolationError("GET RESPONSE must use P1=00, P2=00")
        elif apdu.ins == 0xF2:
            if apdu.p1 != 0x00 or apdu.p2 != 0x00:
                raise PolicyViolationError("STATUS must use P1=00, P2=00")
        elif apdu.ins == 0xB2 and (apdu.p2 & 0x07) not in (0x04,):
            raise PolicyViolationError("READ RECORD must use P2 record mode (low bits 100b)")
        elif apdu.ins in (0xB0, 0xB2, 0xC0, 0xF2) and apdu.data:
            raise PolicyViolationError(f"{ins_name} must not carry command data")
        return PolicyDecision(
            allowed=True,
            ins_name=ins_name,
            cla_name=cla_name,
            reason="Read-oriented command accepted by the read-only APDU policy.",
        )


class UnsafeAPDUPolicy:
    """Explicit one-shot bypass for an authorized raw APDU.

    This policy is never used by normal CardSession.transmit(). It exists only
    for transmit_raw_authorized() after all external write gates have passed.
    """

    def authorize(
        self, apdu: CommandAPDU, authorization: WriteAuthorization
    ) -> PolicyDecision:
        if not authorization.authorized:
            raise PolicyViolationError(
                "Write-class raw APDU requires enabled, phrase-confirmed authorization",
                hint="Provide --enable-writes, SCA_ENABLE_WRITES=1, and the exact confirmation phrase.",
            )
        ins_name = INS_NAMES.get(apdu.ins) or DANGEROUS_INS.get(
            apdu.ins, f"RAW(0x{apdu.ins:02X})"
        )
        return PolicyDecision(
            allowed=True,
            ins_name=ins_name,
            cla_name=CLA_NAMES.get(apdu.cla, f"RAW(0x{apdu.cla:02X})"),
            reason=f"unsafe-write authorized by {authorization.source}",
        )
