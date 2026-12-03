from __future__ import annotations

from pydantic import BaseModel, Field

from sim_analyzer.models import AnalysisReport


class FileChange(BaseModel):
    path: str
    before: str
    after: str
    changed_fields: list[str] = Field(default_factory=list)


class ReportDiff(BaseModel):
    identical: bool
    added_files: list[str] = Field(default_factory=list)
    removed_files: list[str] = Field(default_factory=list)
    changed_files: list[FileChange] = Field(default_factory=list)
    added_applications: list[str] = Field(default_factory=list)
    removed_applications: list[str] = Field(default_factory=list)
    network_changes: list[str] = Field(default_factory=list)
    service_changes: list[str] = Field(default_factory=list)


def _file_signature(report: AnalysisReport) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    for entry in report.files:
        result[entry.path] = {
            "status": entry.status.value,
            "size": entry.size,
            "record_count": entry.record_count,
            "decoded": str(entry.decoded),
            "readable": entry.readable,
        }
    return result


def compare_reports(left: AnalysisReport, right: AnalysisReport) -> ReportDiff:
    left_files = _file_signature(left)
    right_files = _file_signature(right)
    added = sorted(set(right_files) - set(left_files))
    removed = sorted(set(left_files) - set(right_files))
    changed: list[FileChange] = []
    for path in sorted(set(left_files) & set(right_files)):
        before = left_files[path]
        after = right_files[path]
        fields = sorted(key for key in before if before[key] != after[key])
        if fields:
            changed.append(
                FileChange(
                    path=path,
                    before=str(before["status"]),
                    after=str(after["status"]),
                    changed_fields=fields,
                )
            )
    left_apps = {app.aid or app.name: app.name for app in left.applications}
    right_apps = {app.aid or app.name: app.name for app in right.applications}
    network_changes: list[str] = []
    for field in ("spn", "home_operator", "registered_network_claim"):
        if getattr(left.network, field) != getattr(right.network, field):
            network_changes.append(f"{field} changed")
    for field in ("spdi", "hplmn", "oplmn", "plmn", "ehplmn"):
        left_values = [item.plmn for item in getattr(left.network, field)]
        right_values = [item.plmn for item in getattr(right.network, field)]
        if left_values != right_values:
            network_changes.append(f"{field} changed: {left_values} -> {right_values}")
    left_opl = [(item.plmn, item.network_name) for item in left.network.opl]
    right_opl = [(item.plmn, item.network_name) for item in right.network.opl]
    if left_opl != right_opl:
        network_changes.append("opl changed")
    service_changes = sorted(
        name
        for name in set(left.services) | set(right.services)
        if left.services.get(name) != right.services.get(name)
    )
    return ReportDiff(
        identical=not (
            added
            or removed
            or changed
            or network_changes
            or service_changes
            or left_apps != right_apps
        ),
        added_files=added,
        removed_files=removed,
        changed_files=changed,
        added_applications=sorted(set(right_apps) - set(left_apps)),
        removed_applications=sorted(set(left_apps) - set(right_apps)),
        network_changes=network_changes,
        service_changes=service_changes,
    )
