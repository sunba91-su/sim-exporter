from __future__ import annotations

import contextlib
import importlib
import os
import sys
from types import ModuleType
from typing import Any


class PySimAdapter:
    """Lazy bridge to an existing pySim checkout.

    pySim is optional. The analyzer's normal read path never depends on it,
    never mutates a card, and never imports it unless explicitly requested.
    """

    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.environ.get("SCA_PYSIM_PATH")
        self.load_error: str | None = None
        self._module: ModuleType | None = None
        self._load()

    def _load(self) -> None:
        inserted = False
        try:
            if self.path:
                sys.path.insert(0, self.path)
                inserted = True
            self._module = importlib.import_module("pySim")
        except Exception as exc:
            self.load_error = f"{type(exc).__name__}: {exc}"
            self._module = None
        finally:
            if inserted:
                with contextlib.suppress(ValueError):
                    sys.path.remove(self.path)  # type: ignore[arg-type]

    @property
    def available(self) -> bool:
        return self._module is not None

    def version(self) -> str | None:
        if self._module is None:
            return None
        value = getattr(self._module, "__version__", None)
        if value:
            return str(value)
        try:
            from importlib.metadata import version

            return version("pySim")
        except Exception:
            return "unknown"

    def decode_plmn(self, value: str) -> dict[str, Any] | None:
        """Use pySim's PLMN decoder when available; otherwise return None."""

        if self._module is None:
            return None
        try:
            utils = importlib.import_module("pySim.utils")
            decoded = utils.dec_plmn(value)
            return dict(decoded)
        except Exception:
            return None
