from __future__ import annotations

from sim_analyzer.core.policy import APDUPolicy

SENSITIVE_FILE_NAMES = frozenset(
    {
        "EF.Ki",
        "EF.Kc",
        "EF.KcGPRS",
        "EF.Keys",
        "EF.IMPI",
        "EF.IMPU",
        "EF.LOCI",
        "EF.PSLOCI",
        "EF.EPSLOCI",
        "EF.SMS",
        "EF.MSISDN",
    }
)


def is_sensitive_file(name: str) -> bool:
    return name in SENSITIVE_FILE_NAMES


__all__ = ["APDUPolicy", "SENSITIVE_FILE_NAMES", "is_sensitive_file"]
