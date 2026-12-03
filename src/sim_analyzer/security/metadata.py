from __future__ import annotations

from sim_analyzer.models import AppKind, ApplicationInfo, FcpInfo, FileEntry, SecurityMetadata


def metadata_from_fcp(path: str, fcp: FcpInfo | None) -> SecurityMetadata:
    if fcp is None:
        return SecurityMetadata(
            file=path,
            notes=["No FCP/security metadata was returned by SELECT."],
        )
    attributes = fcp.security_attributes
    compact = attributes.get("compact")
    referenced = attributes.get("referenced")
    access_rules: list[str] = []
    referenced_arr: list[str] = []
    if compact:
        access_rules.append(f"compact security attributes: {compact}")
    if referenced:
        access_rules.append(f"referenced security attributes: {referenced}")
        referenced_arr.append(str(referenced))
    notes = [
        "Update permission is not inferred from a successful READ; administrative permission is not inferred either.",
        "Security attributes are displayed as metadata; no authorization was attempted.",
    ]
    if not attributes:
        notes.append("No security attributes were present in the FCP.")
    return SecurityMetadata(
        file=path,
        lifecycle=fcp.lifecycle,
        access_rules=access_rules,
        referenced_arr=referenced_arr,
        compact_security=str(compact) if compact else None,
        read_allowed=None,
        update_allowed=None,
        administrative_allowed=None,
        notes=notes,
    )


def build_security_metadata(
    files: list[FileEntry], applications: list[ApplicationInfo]
) -> list[SecurityMetadata]:
    result: list[SecurityMetadata] = []
    for entry in files:
        result.append(metadata_from_fcp(entry.path, entry.fcp))
    for application in applications:
        if application.kind == AppKind.ISD or "Security Domain" in application.name:
            result.append(
                SecurityMetadata(
                    file=f"{application.name} ({application.aid or 'no AID'})",
                    lifecycle=application.lifecycle,
                    notes=[
                        "Issuer Security Domain metadata is shown for situational awareness only.",
                        "No GlobalPlatform command, key operation, or privilege change is performed.",
                    ],
                )
            )
    return result
