from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sim_analyzer.core.apdu import CommandAPDU, ResponseAPDU
from sim_analyzer.core.card_session import CardSession
from sim_analyzer.core.write_authorization import WriteAuthorization
from sim_analyzer.crud.encoders import encode_decoded
from sim_analyzer.crud.models import MutationOperation, MutationResult
from sim_analyzer.exceptions import (
    AccessDeniedError,
    AuthenticationFailedError,
    SCAError,
    WriteVerificationError,
)
from sim_analyzer.filesystem.discovery import ISIM_AID, USIM_AID
from sim_analyzer.filesystem.models import FileDefinition
from sim_analyzer.models import FileStructure


class CrudService:
    """Registry-scoped, ADM-authorized file mutations."""

    def __init__(
        self,
        session: CardSession,
        authorization: WriteAuthorization,
        *,
        backup_dir: str | Path = "reports/backups",
    ) -> None:
        self.session = session
        self.authorization = authorization
        self.backup_dir = Path(backup_dir)
        self._adm_verified = False

    def _require_authorization(self) -> None:
        if not self.authorization.authorized:
            raise SCAError("CRUD operation requires a valid write authorization")

    def _send(self, apdu: CommandAPDU) -> ResponseAPDU:
        self._require_authorization()
        return self.session.transmit_raw_authorized(apdu, self.authorization, follow=False)

    def _select_app(self, definition: FileDefinition) -> None:
        if definition.app == "MF":
            response = self.session.select_file(0x3F00)
        elif definition.app == "USIM":
            response = self.session.select_application(USIM_AID)
        elif definition.app == "ISIM":
            response = self.session.select_application(ISIM_AID)
        else:
            raise SCAError(f"Unsupported CRUD application {definition.app}")
        if not response.is_success:
            raise AccessDeniedError(
                f"Cannot select {definition.app}: {response.sw_hex} {response.info.meaning}"
            )

    def verify_adm(self, secret: str | bytes, key_reference: int = 0x0A) -> bool:
        data = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
        if not 1 <= len(data) <= 8:
            raise AuthenticationFailedError("ADM/PIN must be 1..8 bytes")
        data = data.ljust(8, b"\xff")
        response = self._send(CommandAPDU(0x00, 0x20, 0x00, key_reference, data))
        if response.is_success:
            self._adm_verified = True
            return True
        if response.sw1 == 0x63 and (response.sw2 & 0xF0) == 0xC0:
            self._adm_verified = False
            retries = response.sw2 & 0x0F
            raise AuthenticationFailedError(
                f"ADM verification failed; {retries} retries reported. SCA will not retry."
            )
        self._adm_verified = False
        raise AuthenticationFailedError(
            f"ADM verification failed: {response.sw_hex} {response.info.meaning}"
        )

    def update_decoded(self, definition: FileDefinition, payload: Any) -> MutationResult:
        encoded = encode_decoded(definition, payload)
        if isinstance(encoded, list):
            return self.update_file(definition, records=encoded)
        return self.update_file(definition, data=encoded)

    def update_file(
        self,
        definition: FileDefinition,
        *,
        data: bytes | None = None,
        records: list[bytes] | None = None,
    ) -> MutationResult:
        self._require_authorization()
        if not self._adm_verified:
            return MutationResult(
                operation=MutationOperation.UPDATE,
                path=definition.path,
                success=False,
                verified=False,
                message="ADM verification is required before a write operation",
            )
        self._select_app(definition)
        response = self.session.select_file(definition.fid)
        if not response.is_success:
            raise AccessDeniedError(
                f"Cannot select {definition.path}: {response.sw_hex} {response.info.meaning}"
            )
        fcp = self.session.select_file(definition.fid, parse=True)
        before_raw, before_records = self._read_current(definition, fcp)
        backup = self._backup(definition, before_raw, before_records)
        if records is not None:
            structure = getattr(fcp, "structure", definition.structure)
            is_record_file = structure in (
                FileStructure.LINEAR_FIXED,
                FileStructure.CYCLIC,
            ) or bool(getattr(fcp, "record_count", None))
            if is_record_file:
                count = (
                    getattr(fcp, "record_count", None)
                    or definition.record_count
                    or len(records)
                )
                length = (
                    getattr(fcp, "record_length", None)
                    or definition.record_length
                    or 0x100
                )
                padded = list(records)
                if len(padded) < count:
                    padded.extend([b"\xff" * length] * (count - len(padded)))
                records = padded[:count]
        if data is not None:
            target_size = getattr(fcp, "size", None) or definition.size
            if target_size is not None and len(data) < target_size:
                data = data.ljust(target_size, b"\xff")
        expected = data if data is not None else b"".join(records or [])
        expected_records = records if records is not None else []
        if data is not None:
            self._write_transparent(data)
        else:
            self._write_records(expected_records)
        after_raw, after_records = self._read_current(definition, fcp)
        verified = (
            after_raw == expected if data is not None else after_records == expected_records
        )
        result = MutationResult(
            operation=MutationOperation.UPDATE,
            path=definition.path,
            success=True,
            verified=verified,
            backup_path=backup,
            message="Updated and read back" if verified else "Updated but read-back verification failed",
        )
        if not verified:
            result.warnings.append(
                "Read-back verification failed; no automatic rollback was performed."
            )
        return result

    def create_file(self, definition: FileDefinition) -> MutationResult:
        self._require_authorization()
        if not self._adm_verified:
            return MutationResult(
                operation=MutationOperation.CREATE,
                path=definition.path,
                success=False,
                verified=False,
                message="ADM verification is required before a create operation",
            )
        self._select_app(definition)
        fcp = self.build_fcp(definition)
        response = self._send(CommandAPDU(0x00, 0xE0, 0x00, 0x00, data=fcp))
        if not response.is_success:
            raise SCAError(
                f"CREATE FILE failed: {response.sw_hex} {response.info.meaning}"
            )
        self.session.select_file(definition.fid)
        read = self.session.select_file(definition.fid)
        if not read.is_success:
            raise WriteVerificationError("CREATE FILE succeeded but the new file is not selectable")
        return MutationResult(
            operation=MutationOperation.CREATE,
            path=definition.path,
            success=True,
            verified=True,
            message="Created and verified",
        )

    def delete_file(self, definition: FileDefinition) -> MutationResult:
        self._require_authorization()
        if not self._adm_verified:
            return MutationResult(
                operation=MutationOperation.DELETE,
                path=definition.path,
                success=False,
                verified=False,
                message="ADM verification is required before a delete operation",
            )
        self._select_app(definition)
        backup = None
        try:
            self.session.select_file(definition.fid)
            raw, records = self._read_current(definition, None)
            backup = self._backup(definition, raw, records)
        except SCAError:
            pass
        response = self._send(
            CommandAPDU(0x00, 0xE4, 0x00, 0x00, definition.fid.to_bytes(2, "big"))
        )
        if not response.is_success:
            raise SCAError(f"DELETE FILE failed: {response.sw_hex} {response.info.meaning}")
        check = self.session.select_file(definition.fid)
        verified = check.status_word == 0x6A82
        if not verified:
            raise WriteVerificationError(
                f"DELETE FILE returned success but SELECT still returned {check.sw_hex}"
            )
        return MutationResult(
            operation=MutationOperation.DELETE,
            path=definition.path,
            success=True,
            verified=True,
            backup_path=backup,
            message="Deleted and verified absent",
        )

    def _read_current(
        self, definition: FileDefinition, fcp: Any
    ) -> tuple[bytes, list[bytes]]:
        structure = getattr(fcp, "structure", definition.structure)
        is_records = structure in (FileStructure.LINEAR_FIXED, FileStructure.CYCLIC)
        if is_records:
            count = getattr(fcp, "record_count", None) or definition.record_count or 0
            length = getattr(fcp, "record_length", None) or definition.record_length or 0x100
            records: list[bytes] = []
            for number in range(1, count + 1):
                response = self.session.read_record(number, min(length, 0x100))
                if not response.is_success:
                    break
                records.append(response.data)
            return b"".join(records), records
        size = getattr(fcp, "size", None) or definition.size or 0x100
        return self.session.read_transparent(size), []

    def _write_transparent(self, data: bytes) -> None:
        offset = 0
        while offset < len(data):
            chunk = data[offset : offset + 0xF0]
            response = self._send(
                CommandAPDU(0x00, 0xD6, (offset >> 8) & 0x7F, offset & 0xFF, data=chunk)
            )
            if not response.is_success:
                raise SCAError(f"UPDATE BINARY failed at offset {offset}: {response.sw_hex}")
            offset += len(chunk)

    def _write_records(self, records: list[bytes]) -> None:
        for index, record in enumerate(records, start=1):
            response = self._send(CommandAPDU(0x00, 0xDC, index, 0x04, data=record))
            if not response.is_success:
                raise SCAError(f"UPDATE RECORD {index} failed: {response.sw_hex}")

    def _backup(
        self, definition: FileDefinition, raw: bytes, records: list[bytes]
    ) -> str:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f")
        safe_path = definition.path.replace("/", "_").replace("\\", "_")
        path = self.backup_dir / f"{stamp}-{safe_path}.json"
        payload = {
            "path": definition.path,
            "fid": definition.fid_hex,
            "app": definition.app,
            "raw": raw.hex().upper(),
            "records": [record.hex().upper() for record in records],
            "created_at": datetime.now(UTC).isoformat(),
        }
        path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        return str(path)

    @staticmethod
    def build_fcp(definition: FileDefinition) -> bytes:
        structure = definition.structure
        descriptor = {
            FileStructure.TRANSPARENT: 0x41,
            FileStructure.LINEAR_FIXED: 0x42,
            FileStructure.CYCLIC: 0x46,
            FileStructure.DF: 0x78,
        }.get(structure, 0x41)
        count = definition.record_count or 1
        record_length = definition.record_length or 0
        size = definition.size
        if size is None and structure in (
            FileStructure.LINEAR_FIXED,
            FileStructure.CYCLIC,
        ):
            size = max(1, record_length * count)
        children = bytearray()
        if size is not None:
            children += b"\x80\x02" + size.to_bytes(2, "big")
        if structure == FileStructure.DF or structure == FileStructure.TRANSPARENT:
            fd = bytes([descriptor, 0x21])
        else:
            fd = (
                bytes([descriptor, 0x21])
                + record_length.to_bytes(2, "big")
                + bytes([count])
            )
        children += b"\x82" + bytes([len(fd)]) + fd
        children += b"\x83\x02" + definition.fid.to_bytes(2, "big")
        children += b"\x8A\x01\x05"
        children += b"\x8C\x04\x00\x00\x00\x00"
        return b"\x62" + bytes([len(children)]) + bytes(children)


__all__ = ["CrudService"]
