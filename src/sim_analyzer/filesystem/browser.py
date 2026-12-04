from __future__ import annotations

import contextlib
from typing import Any, cast

from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.fcp import parse_fcp
from sim_analyzer.core.tlv import parse_tlv
from sim_analyzer.decoders.iccid import decode_iccid
from sim_analyzer.decoders.network import (
    correlate_pnn_opl,
    decode_imsi_domain,
    decode_opl_record,
    decode_pnn_record,
    decode_spdi,
    decode_spn,
)
from sim_analyzer.decoders.plmn import decode_plmn, decode_xplmn_act, lookup_network
from sim_analyzer.decoders.services import TableName, decode_service_table
from sim_analyzer.exceptions import (
    AccessDeniedError,
    CardRemovedError,
    CardUnpoweredError,
    CommunicationError,
    MalformedDataError,
    SCAError,
    SharingViolationError,
)
from sim_analyzer.filesystem.discovery import app_key, discover_applications
from sim_analyzer.filesystem.models import FileDefinition, TreeNode
from sim_analyzer.filesystem.registry import all_definitions, registry_for
from sim_analyzer.models import (
    AppKind,
    ApplicationInfo,
    DecodedField,
    FcpInfo,
    FileEntry,
    FileRecord,
    FileStatus,
    FileStructure,
    OplEntry,
    PlmnEntry,
)


class FilesystemBrowser:
    """Bounded, registry-driven filesystem scanner.

    It never enumerates arbitrary FIDs. Every SELECT comes from the published
    standard registry or from an application advertised by EF.DIR.
    """

    def __init__(self, session: CardSession | None, *, max_files: int = 64) -> None:
        self.session = session
        self.max_files = max_files

    def model_entries(self) -> list[FileEntry]:
        return [
            FileEntry(
                path=definition.path,
                fid=definition.fid_hex,
                name=definition.name,
                app=definition.app,
                structure=definition.structure,
                size=definition.size,
                record_length=definition.record_length,
                record_count=definition.record_count,
                status=FileStatus.MODEL_ONLY,
                readable=None,
                warnings=["Defined by the standard model; no card read performed."],
            )
            for definition in all_definitions()
        ]

    def scan(
        self,
        applications: list[ApplicationInfo] | None = None,
        definitions: tuple[FileDefinition, ...] | None = None,
    ) -> list[FileEntry]:
        if self.session is None:
            return self.model_entries()
        if applications is None:
            applications = discover_applications(self.session)
        apps_by_key: dict[str, ApplicationInfo] = {app_key(app): app for app in applications}
        apps_by_key.setdefault("MF", ApplicationInfo(name="UICC", kind=AppKind.UICC))
        entries: list[FileEntry] = []
        context: dict[str, Any] = {}
        try:
            for app in ("MF", "USIM", "ISIM"):
                application = apps_by_key.get(app)
                if application is None:
                    for definition in definitions or registry_for(app):
                        entries.append(self._model_entry(definition))
                    continue
                if not self._select_application(application):
                    for definition in definitions or registry_for(app):
                        entries.append(self._unselected_entry(definition, "Application not selectable"))
                    continue
                for definition in definitions or registry_for(app):
                    if len(entries) >= self.max_files:
                        break
                    entry = self._scan_definition(definition, context)
                    entries.append(entry)
        finally:
            if self.session.connected:
                with contextlib.suppress(SCAError):
                    self.session.select_file(0x3F00)
        return entries

    def inspect(
        self,
        definition: FileDefinition,
        applications: list[ApplicationInfo] | None = None,
        context: dict[str, Any] | None = None,
    ) -> FileEntry:
        if self.session is None:
            matching = [item for item in self.model_entries() if item.path == definition.path]
            return matching[0] if matching else self._unselected_entry(definition, "No card session")
        if definition.app == "MF":
            self.session.select_file(0x3F00)
        else:
            apps = applications if applications is not None else discover_applications(self.session)
            application = next(
                (app for app in apps if app_key(app) == definition.app), None
            )
            if application is None or not self._select_application(application):
                return self._unselected_entry(definition, "Application not selectable")
        return self._scan_definition(definition, context or {})

    def _select_application(self, application: ApplicationInfo) -> bool:
        assert self.session is not None
        if application.kind == AppKind.UICC:
            response = self.session.select_file(0x3F00)
        elif application.aid:
            response = self.session.select_application(application.aid)
        else:
            return False
        return bool(response.is_success)

    def _model_entry(self, definition: FileDefinition) -> FileEntry:
        return FileEntry(
            path=definition.path,
            fid=definition.fid_hex,
            name=definition.name,
            app=definition.app,
            structure=definition.structure,
            size=definition.size,
            record_length=definition.record_length,
            record_count=definition.record_count,
            status=FileStatus.MODEL_ONLY,
            readable=None,
            warnings=["Standard-model entry; application/file was not physically verified."],
        )

    def _unselected_entry(self, definition: FileDefinition, reason: str) -> FileEntry:
        return FileEntry(
            path=definition.path,
            fid=definition.fid_hex,
            name=definition.name,
            app=definition.app,
            structure=definition.structure,
            size=definition.size,
            record_length=definition.record_length,
            record_count=definition.record_count,
            status=FileStatus.UNKNOWN,
            readable=None,
            reason=reason,
        )

    def _scan_definition(self, definition: FileDefinition, context: dict[str, Any]) -> FileEntry:
        assert self.session is not None
        entry = FileEntry(
            path=definition.path,
            fid=definition.fid_hex,
            name=definition.name,
            app=definition.app,
            structure=definition.structure,
            size=definition.size,
            record_length=definition.record_length,
            record_count=definition.record_count,
            status=FileStatus.UNKNOWN,
        )
        try:
            response = self.session.select_file(definition.fid)
        except SCAError as exc:
            entry.reason = exc.message
            return entry
        if response.status_word == 0x6A82:
            entry.status = FileStatus.NOT_FOUND
            entry.readable = False
            entry.reason = "File not found on this card"
            return entry
        if response.status_word in (0x6982, 0x6985, 0x6986):
            entry.status = FileStatus.RESTRICTED
            entry.readable = False
            entry.reason = response.info.meaning
            return entry
        if not response.is_success:
            entry.status = FileStatus.UNKNOWN
            entry.readable = None
            entry.reason = f"SELECT returned {response.sw_hex}: {response.info.meaning}"
            return entry

        fcp: FcpInfo | None = None
        if response.data:
            try:
                fcp = parse_fcp(response.data)
            except MalformedDataError as exc:
                entry.warnings.append(f"FCP parse warning: {exc}")
        entry.fcp = fcp
        if fcp is not None:
            entry.structure = fcp.structure
            entry.size = fcp.size if fcp.size is not None else entry.size
            entry.record_length = (
                fcp.record_length if fcp.record_length is not None else entry.record_length
            )
            entry.record_count = (
                fcp.record_count if fcp.record_count is not None else entry.record_count
            )
            entry.size = fcp.size if fcp.size is not None else entry.size
            if fcp.uicc_characteristics:
                entry.fields.append(
                    DecodedField(name="uicc_characteristics", value=fcp.uicc_characteristics)
                )
            if fcp.available_memory is not None:
                entry.fields.append(
                    DecodedField(name="available_memory", value=fcp.available_memory, unit="bytes")
                )
            if fcp.lifecycle:
                entry.fields.append(DecodedField(name="lifecycle", value=fcp.lifecycle))
        entry.status = FileStatus.CONFIRMED

        try:
            raw, records, partial, read_warnings = self._read_content(definition, fcp)
        except AccessDeniedError as exc:
            entry.status = FileStatus.RESTRICTED
            entry.readable = False
            entry.reason = str(exc)
            return entry
        except (CardRemovedError, CardUnpoweredError, CommunicationError, SharingViolationError):
            raise
        except SCAError as exc:
            entry.status = FileStatus.UNKNOWN
            entry.readable = None
            entry.reason = str(exc)
            return entry
        entry.raw = raw.hex().upper() if raw else ""
        entry.records = records
        entry.partial = partial
        entry.warnings.extend(read_warnings)
        decoded, warnings = self._decode(definition, raw, records, context)
        entry.decoded = decoded
        entry.warnings.extend(warnings)
        if partial:
            entry.status = FileStatus.CONFIRMED
            entry.readable = False
            if not entry.reason:
                entry.reason = "Partial read; expected size or record count was not reached"
        else:
            entry.status = FileStatus.READABLE if raw or records else FileStatus.CONFIRMED
            entry.readable = True
        self._apply_public_metadata(entry, definition)
        return entry

    def _read_content(
        self, definition: FileDefinition, fcp: FcpInfo | None
    ) -> tuple[bytes, list[FileRecord], bool, list[str]]:
        assert self.session is not None
        warnings: list[str] = []
        structure = fcp.structure if fcp and fcp.structure != FileStructure.UNKNOWN else definition.structure
        is_record_file = structure in (FileStructure.LINEAR_FIXED, FileStructure.CYCLIC)
        if not is_record_file and fcp and fcp.record_count:
            is_record_file = True
        if is_record_file:
            expected_count = (fcp.record_count if fcp else None) or definition.record_count
            length = (fcp.record_length if fcp else None) or definition.record_length or 0x100
            records: list[FileRecord] = []
            limit = expected_count or 64
            partial = False
            for number in range(1, limit + 1):
                response = self.session.read_record(number, min(length or 0x100, 0x100))
                if response.status_word in (0x6A83, 0x6A82):
                    if expected_count is not None:
                        partial = True
                        warnings.append(
                            f"Expected {expected_count} records but record {number} is absent"
                        )
                    break
                if not response.is_success:
                    if not records:
                        if response.status_word in (0x6982, 0x6985, 0x6986):
                            raise AccessDeniedError(
                                f"READ RECORD {number} returned {response.sw_hex}: {response.info.meaning}"
                            )
                        raise SCAError(
                            f"READ RECORD {number} returned {response.sw_hex}: {response.info.meaning}"
                        )
                    partial = True
                    warnings.append(
                        f"READ RECORD {number} failed after {len(records)} records: {response.sw_hex}"
                    )
                    break
                if response.data and len(response.data) < min(length or 0x100, 0x100):
                    partial = True
                    warnings.append(f"Record {number} is shorter than expected ({len(response.data)} bytes)")
                records.append(
                    FileRecord(number=number, raw=response.data.hex().upper())
                )
            if expected_count is None and len(records) == limit:
                partial = True
                warnings.append("Record scan reached the 64-record safety cap")
            if expected_count is not None and len(records) < expected_count:
                partial = True
            raw = b"".join(bytes.fromhex(record.raw) for record in records)
            return raw, records, partial, warnings
        expected_size = (fcp.size if fcp else None) or definition.size
        partial = False
        if expected_size is None:
            resolved_size = 0x100
        else:
            resolved_size = expected_size
        if resolved_size > 4096:
            resolved_size = 4096
            partial = True
            warnings.append(f"Read capped at 4096 of {expected_size} bytes")
        data = bytearray()
        while len(data) < resolved_size:
            chunk_size = min(0x100, resolved_size - len(data))
            response = self.session.read_binary(len(data), chunk_size)
            if response.status_word == 0x6282:
                break
            if not response.is_success:
                if not data:
                    if response.status_word in (0x6982, 0x6985, 0x6986):
                        raise AccessDeniedError(
                            f"READ BINARY returned {response.sw_hex}: {response.info.meaning}"
                        )
                    raise SCAError(
                        f"READ BINARY returned {response.sw_hex}: {response.info.meaning}"
                    )
                partial = True
                warnings.append(
                    f"READ BINARY failed after {len(data)} bytes: {response.sw_hex}"
                )
                break
            if not response.data:
                break
            data.extend(response.data)
        if expected_size is not None and len(data) < min(expected_size, 4096):
            partial = True
            warnings.append(f"Read {len(data)} of {expected_size} expected bytes")
        return bytes(data), [], partial, warnings

    def _decode(
        self,
        definition: FileDefinition,
        raw: bytes,
        records: list[FileRecord],
        context: dict[str, Any],
    ) -> tuple[Any, list[str]]:
        decoder = definition.decoder
        warnings: list[str] = []
        if decoder is None or not raw:
            return None, warnings
        try:
            if decoder == "iccid":
                return decode_iccid(raw).iccid, warnings
            if decoder == "spn":
                return decode_spn(raw).text, warnings
            if decoder == "domain":
                return decode_imsi_domain(raw), warnings
            if decoder in {"ust", "est", "ist"}:
                return decode_service_table(raw, cast(TableName, decoder.upper())), warnings
            if decoder == "spdi":
                return decode_spdi(raw), warnings
            if decoder == "pnn":
                names = [decode_pnn_record(record.raw) for record in records]
                for record, name in zip(records, names, strict=False):
                    record.decoded = name
                context["pnn"] = names
                return names, warnings
            if decoder == "opl":
                decoded_by_number: dict[int, OplEntry] = {}
                for record in records:
                    entry = decode_opl_record(record.raw)
                    if entry is not None:
                        entry = entry.model_copy(update={"record": record.number})
                        decoded_by_number[record.number] = entry
                pnn = context.get("pnn", [])
                correlated = correlate_pnn_opl(pnn, list(decoded_by_number.values()))
                by_number = {entry.record: entry for entry in correlated}
                for record in records:
                    entry = by_number.get(record.number)
                    record.decoded = entry.model_dump() if entry is not None else None
                return correlated, warnings
            if decoder == "plmn_act":
                entries: list[PlmnEntry] = []
                for record in records:
                    if all(byte == 0xFF for byte in bytes.fromhex(record.raw)):
                        continue
                    item = decode_xplmn_act(record.raw)
                    record.decoded = item.model_dump()
                    entries.append(item)
                return entries, warnings
            if decoder == "plmn":
                entries = []
                for record in records:
                    if all(byte == 0xFF for byte in bytes.fromhex(record.raw)):
                        continue
                    plmn_info = decode_plmn(record.raw)
                    record.decoded = plmn_info.plmn
                    entries.append(
                        PlmnEntry(
                            mcc=plmn_info.mcc,
                            mnc=plmn_info.mnc,
                            plmn=plmn_info.plmn,
                            raw=plmn_info.raw,
                            equivalent_home=True,
                        )
                    )
                return entries, warnings
            if decoder == "language":
                if records:
                    return [record.raw for record in records], warnings
                return raw.decode("ascii", errors="replace").replace("\xff", "").strip(), warnings
            if decoder == "ad":
                return {
                    "raw": raw.hex().upper(),
                    "mnc_len": raw[-1] & 0x0F if raw else None,
                    "ms_operation_mode": f"0x{raw[0]:02X}" if raw else None,
                }, warnings
            if decoder == "umpc":
                return {
                    "max_current_ma": raw[0] if raw else None,
                    "t_op_s": raw[1] if len(raw) > 1 else None,
                }, warnings
            if decoder in {"pcscf", "imsconfig"}:
                items: Any = []
                if not raw or all(byte == 0xFF for byte in raw):
                    return [], warnings
                for record in records:
                    try:
                        items.append([tlv.to_dict() for tlv in parse_tlv(bytes.fromhex(record.raw))])
                    except MalformedDataError:
                        warnings.append(f"Malformed {definition.name} record {record.number}")
                if not records:
                    try:
                        items = [tlv.to_dict() for tlv in parse_tlv(raw)]
                    except MalformedDataError:
                        warnings.append(f"Malformed {definition.name}")
                return items, warnings
            if decoder == "ehplmnpi":
                return {0: "no_preference", 1: "display_highest_prio_only", 2: "display_all"}.get(
                    raw[0], f"unknown (0x{raw[0]:02X})"
                ), warnings
            if decoder == "ef_dir":
                return raw.hex().upper(), warnings
        except (MalformedDataError, ValueError) as exc:
            warnings.append(f"Decode warning: {exc}")
            return None, warnings
        return None, warnings

    def _apply_public_metadata(self, entry: FileEntry, definition: FileDefinition) -> None:
        if entry.decoded and definition.decoder in {"plmn", "plmn_act", "spdi"}:
            first = entry.decoded[0] if isinstance(entry.decoded, list) else None
            if isinstance(first, PlmnEntry):
                operator = lookup_network(first.mcc, first.mnc)
                if operator:
                    entry.fields.append(DecodedField(name="operator_hint", value=operator))


def build_tree(entries: list[FileEntry]) -> list[TreeNode]:
    roots: dict[str, TreeNode] = {}
    for entry in entries:
        parts = entry.path.split("/")
        if len(parts) < 2:
            continue
        root_name = parts[0]
        root = roots.setdefault(root_name, TreeNode(name=root_name, path=root_name))
        current = root
        for part in parts[1:-1]:
            child = next((node for node in current.children if node.name == part), None)
            if child is None:
                child = TreeNode(name=part, path=f"{current.path}/{part}")
                current.children.append(child)
            current = child
        current.children.append(
            TreeNode(
                name=parts[-1],
                path=entry.path,
                kind="file",
            )
        )
    return sorted(roots.values(), key=lambda node: node.name)
