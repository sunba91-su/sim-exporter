from __future__ import annotations

from enum import StrEnum


class ErrorCategory(StrEnum):
    USAGE = "usage"
    CONFIG = "config"
    NO_READER = "no_reader"
    NO_CARD = "no_card"
    CARD_REMOVED = "card_removed"
    UNPOWERED = "unpowered"
    PROTOCOL = "protocol"
    SHARING = "sharing"
    COMMUNICATION = "communication"
    FILE_NOT_FOUND = "file_not_found"
    ACCESS_DENIED = "access_denied"
    MALFORMED = "malformed"
    UNSUPPORTED = "unsupported"
    POLICY = "policy"
    EXPORT = "export"
    HARDWARE = "hardware"
    INTERNAL = "internal"


class SCAError(Exception):
    """Base class for all expected application errors."""

    category = ErrorCategory.INTERNAL
    exit_code = 5

    def __init__(self, message: str, *, hint: str | None = None, scard_code: int | None = None):
        super().__init__(message)
        self.message = message
        self.hint = hint
        self.scard_code = scard_code

    def to_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "category": self.category.value,
            "message": self.message,
        }
        if self.hint:
            payload["hint"] = self.hint
        if self.scard_code is not None:
            payload["scard_code"] = f"0x{self.scard_code:08X}"
        return payload


class ConfigError(SCAError):
    category = ErrorCategory.CONFIG
    exit_code = 2


class NoReaderError(SCAError):
    category = ErrorCategory.NO_READER
    exit_code = 3


class NoCardError(SCAError):
    category = ErrorCategory.NO_CARD
    exit_code = 4


class CardRemovedError(NoCardError):
    category = ErrorCategory.CARD_REMOVED


class CardUnpoweredError(SCAError):
    category = ErrorCategory.UNPOWERED
    exit_code = 4


class ProtocolMismatchError(SCAError):
    category = ErrorCategory.PROTOCOL
    exit_code = 5


class SharingViolationError(SCAError):
    category = ErrorCategory.SHARING
    exit_code = 5


class CommunicationError(SCAError):
    category = ErrorCategory.COMMUNICATION
    exit_code = 5


class FileNotFoundOnCardError(SCAError):
    category = ErrorCategory.FILE_NOT_FOUND
    exit_code = 5


class AccessDeniedError(SCAError):
    category = ErrorCategory.ACCESS_DENIED
    exit_code = 5


class MalformedDataError(SCAError):
    category = ErrorCategory.MALFORMED
    exit_code = 5


class UnsupportedFeatureError(SCAError):
    category = ErrorCategory.UNSUPPORTED
    exit_code = 5


class PolicyViolationError(SCAError):
    category = ErrorCategory.POLICY
    exit_code = 6


class ExportError(SCAError):
    category = ErrorCategory.EXPORT
    exit_code = 2


class AuthenticationFailedError(SCAError):
    category = ErrorCategory.ACCESS_DENIED
    exit_code = 5


class WriteVerificationError(SCAError):
    category = ErrorCategory.COMMUNICATION
    exit_code = 5


class BackupError(SCAError):
    category = ErrorCategory.INTERNAL
    exit_code = 5
