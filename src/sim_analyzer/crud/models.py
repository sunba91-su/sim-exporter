from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class MutationOperation(StrEnum):
    UPDATE = "update"
    CREATE = "create"
    DELETE = "delete"


class MutationPlan(BaseModel):
    operation: MutationOperation
    path: str
    fid: str
    app: str
    before_raw: str = ""
    after_raw: str = ""
    before_decoded: Any = None
    after_decoded: Any = None
    record_count: int = 0
    warnings: list[str] = Field(default_factory=list)


class MutationResult(BaseModel):
    operation: MutationOperation
    path: str
    success: bool
    verified: bool
    backup_path: str | None = None
    message: str = ""
    warnings: list[str] = Field(default_factory=list)


class CrudRequest(BaseModel):
    action: MutationOperation
    path: str
    adm: str
    phrase: str
    key_reference: int = 0x0A
    payload: Any = None
    raw_mode: bool = False
