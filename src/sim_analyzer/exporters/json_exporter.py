from __future__ import annotations

import json

from sim_analyzer.exporters.base import sanitized
from sim_analyzer.models import AnalysisReport


def to_json(report: AnalysisReport, *, redact: bool = True) -> str:
    payload = sanitized(report, redact).model_dump(mode="json")
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
