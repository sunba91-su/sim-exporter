from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

WRITE_CONFIRMATION_PHRASE = "I UNDERSTAND THE RISK"


class WriteAuthorization(BaseModel):
    """One-shot authorization for a write-class raw APDU."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = False
    phrase: str = ""
    operator_confirmed: bool = False
    source: Literal["cli", "tui"] = "cli"

    @property
    def authorized(self) -> bool:
        return (
            self.enabled
            and self.phrase == WRITE_CONFIRMATION_PHRASE
            and self.operator_confirmed
        )
