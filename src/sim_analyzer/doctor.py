from __future__ import annotations

import contextlib
import platform
import shutil
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from pydantic import BaseModel, Field

from sim_analyzer.config import AppConfig
from sim_analyzer.core.atr import parse_atr
from sim_analyzer.core.backend import CardBackend, PcscBackend
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.exceptions import SCAError


class DoctorCheck(BaseModel):
    name: str
    status: str
    detail: str


class DoctorReport(BaseModel):
    healthy: bool
    checks: list[DoctorCheck] = Field(default_factory=list)
    platform: dict[str, str] = Field(default_factory=dict)
    reader: str | None = None


def _package_version(name: str) -> str:
    try:
        return version(name)
    except PackageNotFoundError:
        return "missing"


def run_doctor(backend: CardBackend | None = None, config: AppConfig | None = None) -> DoctorReport:
    config = config or AppConfig()
    backend = backend or PcscBackend()
    checks: list[DoctorCheck] = []
    checks.append(
        DoctorCheck(
            name="python",
            status="ok" if platform.python_version().startswith("3.14") else "warn",
            detail=f"{platform.python_version()} ({platform.machine()})",
        )
    )
    checks.append(
        DoctorCheck(
            name="pyscard",
            status="ok" if _package_version("pyscard") != "missing" else "error",
            detail=_package_version("pyscard"),
        )
    )
    checks.append(
        DoctorCheck(
            name="pydantic",
            status="ok",
            detail=_package_version("pydantic"),
        )
    )
    pcscd = shutil.which("pcscd")
    using_mock = backend.__class__.__name__ == "MockCardBackend"
    checks.append(
        DoctorCheck(
            name="pcsc",
            status="ok" if pcscd or using_mock else "error",
            detail=(
                "mock backend (PC/SC not required)"
                if using_mock
                else (pcscd or "pcscd not found")
            ),
        )
    )
    readers = []
    try:
        readers = backend.list_readers()
        checks.append(
            DoctorCheck(
                name="reader",
                status="ok" if readers else "error",
                detail=", ".join(reader.name for reader in readers) or "No readers found",
            )
        )
    except SCAError as exc:
        checks.append(DoctorCheck(name="reader", status="error", detail=exc.message))

    if readers:
        session = CardSession(backend, config)
        try:
            selected = session.connect()
            checks.append(
                DoctorCheck(
                    name="card",
                    status="ok",
                    detail=f"Connected with {selected.protocol}",
                )
            )
            atr = parse_atr(session.atr)
            checks.append(
                DoctorCheck(
                    name="atr",
                    status="ok",
                    detail=f"{atr.protocol}; TCK {'valid' if atr.checksum_valid else 'not present/invalid'}",
                )
            )
        except SCAError as exc:
            checks.append(DoctorCheck(name="card", status="error", detail=exc.message))
            checks.append(DoctorCheck(name="atr", status="error", detail="unavailable"))
        finally:
            session.disconnect()
    else:
        checks.append(DoctorCheck(name="card", status="error", detail="No reader available"))
        checks.append(DoctorCheck(name="atr", status="error", detail="unavailable"))

    healthy = not any(check.status == "error" for check in checks)
    os_release: dict[str, str] = {}
    with contextlib.suppress(OSError):
        os_release = platform.freedesktop_os_release()
    return DoctorReport(
        healthy=healthy,
        checks=checks,
        platform={
            "system": platform.system(),
            "release": platform.release(),
            "os": os_release.get("PRETTY_NAME", platform.platform()),
            "python": platform.python_version(),
            "arch": platform.machine(),
            "pcscd_path": pcscd or "",
            "pcscd_socket": str(Path("/run/pcscd/pcscd.comm")),
        },
        reader=readers[0].name if readers else None,
    )
