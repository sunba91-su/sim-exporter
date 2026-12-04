from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def normalize_protocol(value: object) -> str:
    """Normalize CLI values and PySCard protocol integers to a protocol label.

    PySCard's ``CardConnection.T0_protocol`` is integer ``1`` and
    ``T1_protocol`` is integer ``2``. Integer ``1`` must never be mistaken for
    T=1.
    """

    if value is None:
        return "auto"
    if isinstance(value, str):
        normalized = value.strip().upper().replace(" ", "")
        if normalized in {"T=0", "T0", "0"}:
            return "T=0"
        if normalized in {"T=1", "T1", "1"}:
            return "T=1"
        if normalized == "AUTO":
            return "auto"
    if value == 0 or value == 1:
        return "T=0"
    if value == 2:
        return "T=1"
    raise ValueError(f"Unsupported protocol {value!r}; expected 'T=0', 'T=1', or 'auto'")


class AppConfig(BaseModel):
    """Runtime configuration.

    Safety-critical switches are intentionally not configurable: production
    execution is always read-only and offline.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    reader: str | None = None
    protocol: str = "auto"
    timeout_ms: int = Field(default=10_000, ge=100, le=120_000)
    connect_timeout_ms: int = Field(default=5_000, ge=100, le=60_000)
    retries: int = Field(default=2, ge=0, le=5)
    redact: bool = True
    offline: Literal[True] = True
    allow_writes: Literal[False] = False
    share_mode: Literal["shared", "exclusive"] = "shared"
    reset_card: bool = False
    verbose: int = Field(default=0, ge=0, le=2)
    debug: bool = False
    output_format: Literal["rich", "json", "csv", "markdown", "html"] = "rich"
    report_dir: str = "reports"
    max_files: int = Field(default=64, ge=1, le=512)
    include_raw: bool = True

    @field_validator("protocol", mode="before")
    @classmethod
    def _validate_protocol(cls, value: object) -> str:
        return normalize_protocol(value)
