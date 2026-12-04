from __future__ import annotations

from dataclasses import dataclass

from sim_analyzer.exceptions import SCAError


@dataclass(frozen=True, slots=True)
class ConnectionHealth:
    pcsc_available: bool
    readers_visible: int
    card_present: bool
    protocol: str | None
    atr: str | None
    error: str | None = None

    @property
    def healthy(self) -> bool:
        return self.pcsc_available and self.readers_visible > 0 and self.card_present


def classify_error(exc: BaseException) -> ConnectionHealth:
    error = exc if isinstance(exc, SCAError) else None
    return ConnectionHealth(
        pcsc_available=False,
        readers_visible=0,
        card_present=False,
        protocol=None,
        atr=None,
        error=error.message if error else str(exc),
    )
