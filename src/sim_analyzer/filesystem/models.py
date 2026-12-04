from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sim_analyzer.models import FileStructure


@dataclass(frozen=True, slots=True)
class FileDefinition:
    name: str
    fid: int
    app: str
    structure: FileStructure = FileStructure.UNKNOWN
    decoder: str | None = None
    size: int | None = None
    record_length: int | None = None
    record_count: int | None = None
    description: str | None = None

    @property
    def path(self) -> str:
        return f"{self.app}/{self.name}"

    @property
    def fid_hex(self) -> str:
        return f"{self.fid:04X}"


@dataclass(frozen=True, slots=True)
class EfDirEntry:
    aid: str
    name: str
    label: str | None = None


@dataclass(slots=True)
class TreeNode:
    name: str
    path: str
    kind: str = "directory"
    children: list[TreeNode] = field(default_factory=list)


def normalize_app_path(value: str) -> str:
    return "/".join(part for part in Path(value).parts if part)
