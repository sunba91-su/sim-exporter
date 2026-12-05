from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from sim_analyzer import __version__


class ConnectionState(StrEnum):
    ABSENT = "absent"
    AVAILABLE = "available"
    CONNECTED = "connected"
    ERROR = "error"


class FileStatus(StrEnum):
    MODEL_ONLY = "model_only"
    CONFIRMED = "confirmed"
    READABLE = "readable"
    RESTRICTED = "restricted"
    UNKNOWN = "unknown"
    NOT_FOUND = "not_found"


class FileStructure(StrEnum):
    TRANSPARENT = "transparent"
    LINEAR_FIXED = "linear_fixed"
    CYCLIC = "cyclic"
    BER_TLV = "ber_tlv"
    DF = "df"
    ADF = "adf"
    UNKNOWN = "unknown"


class AppKind(StrEnum):
    UICC = "uicc"
    SIM = "sim"
    USIM = "usim"
    ISIM = "isim"
    ISD = "issuer_security_domain"
    UNKNOWN = "unknown"


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ReaderInfo(Model):
    index: int = 0
    name: str
    vendor: str | None = None
    product: str | None = None
    usb_vid: str | None = None
    usb_pid: str | None = None
    card_present: bool = False
    protocol: str | None = None
    atr: str | None = None
    state: ConnectionState = ConnectionState.AVAILABLE
    detail: str | None = None


class AtrInfo(Model):
    raw: str
    convention: Literal["direct", "inverse"] = "direct"
    protocol: str = "unknown"
    interface_bytes: list[str] = Field(default_factory=list)
    historical_bytes: str = ""
    tck: str | None = None
    checksum_valid: bool | None = None
    fi: int | None = None
    di: int | None = None
    clock_hz: float | None = None
    bit_rate: float | None = None
    warnings: list[str] = Field(default_factory=list)
    proprietary: list[str] = Field(default_factory=list)


class FcpInfo(Model):
    raw: str = ""
    file_id: str | None = None
    size: int | None = None
    total_size: int | None = None
    short_file_id: int | None = None
    structure: FileStructure = FileStructure.UNKNOWN
    record_length: int | None = None
    record_count: int | None = None
    lifecycle: str | None = None
    file_descriptor: str | None = None
    security_attributes: dict[str, Any] = Field(default_factory=dict)
    uicc_characteristics: str | None = None
    available_memory: int | None = None
    pin_status_template: dict[str, Any] = Field(default_factory=dict)
    raw_tlvs: list[dict[str, Any]] = Field(default_factory=list)


class CardInfo(Model):
    atr: str = ""
    iccid: str | None = None
    imsi: str | None = None
    mf_fid: str | None = "3F00"
    lifecycle: str | None = None
    uicc_characteristics: str | None = None
    available_memory: int | None = None
    apdu_class: str | None = None
    select_control: str | None = None
    protocol: str | None = None
    applications_count: int = 0
    warnings: list[str] = Field(default_factory=list)


class ApplicationInfo(Model):
    name: str
    aid: str | None = None
    kind: AppKind = AppKind.UNKNOWN
    file_id: str | None = None
    lifecycle: str | None = None
    source: str = "EF.DIR"
    selected: bool = False
    fcp: FcpInfo | None = None
    status: str = "discovered"
    warning: str | None = None


class DecodedField(Model):
    name: str
    value: Any = None
    unit: str | None = None
    description: str | None = None
    raw: str | None = None


class FileRecord(Model):
    number: int
    raw: str
    decoded: Any = None
    warning: str | None = None


class FileEntry(Model):
    path: str
    fid: str
    name: str
    app: str = "MF"
    sfid: int | None = None
    structure: FileStructure = FileStructure.UNKNOWN
    size: int | None = None
    record_length: int | None = None
    record_count: int | None = None
    status: FileStatus = FileStatus.MODEL_ONLY
    readable: bool | None = None
    partial: bool = False
    reason: str | None = None
    fcp: FcpInfo | None = None
    raw: str | None = None
    records: list[FileRecord] = Field(default_factory=list)
    decoded: Any = None
    fields: list[DecodedField] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class NetworkName(Model):
    record: int
    text: str | None = None
    raw: str = ""
    decoded: bool = True
    warning: str | None = None


class OplEntry(Model):
    record: int
    mcc: str
    mnc: str
    plmn: str
    lac_min: str
    lac_max: str
    pnn_record: int | None = None
    network_name: str | None = None
    raw: str = ""


class PlmnEntry(Model):
    mcc: str
    mnc: str
    plmn: str
    access_technologies: list[str] = Field(default_factory=list)
    source: str = ""
    raw: str = ""
    home: bool = False
    preferred: bool = False
    equivalent_home: bool = False


class NetworkInfo(Model):
    pnn: list[NetworkName] = Field(default_factory=list)
    opl: list[OplEntry] = Field(default_factory=list)
    hplmn: list[PlmnEntry] = Field(default_factory=list)
    oplmn: list[PlmnEntry] = Field(default_factory=list)
    plmn: list[PlmnEntry] = Field(default_factory=list)
    ehplmn: list[PlmnEntry] = Field(default_factory=list)
    spdi: list[PlmnEntry] = Field(default_factory=list)
    spn: str | None = None
    display_condition: str | None = None
    home_operator: str | None = None
    registered_network_claim: Literal["not_available_from_card_only"] = "not_available_from_card_only"
    warnings: list[str] = Field(default_factory=list)


class ServiceEntry(Model):
    number: int
    name: str
    available: bool = False
    enabled: bool | None = None
    reserved: bool = False
    unknown: bool = False
    description: str | None = None
    standard: str | None = None


class ServiceTable(Model):
    name: str
    raw: str
    standard: str | None = None
    entries: list[ServiceEntry] = Field(default_factory=list)
    enabled_count: int = 0
    available_count: int = 0
    warnings: list[str] = Field(default_factory=list)


class SecurityMetadata(Model):
    file: str
    lifecycle: str | None = None
    access_rules: list[str] = Field(default_factory=list)
    referenced_arr: list[str] = Field(default_factory=list)
    compact_security: str | None = None
    read_allowed: bool | None = None
    update_allowed: bool | None = None
    administrative_allowed: bool | None = None
    notes: list[str] = Field(default_factory=list)


class ApduLogEntry(Model):
    sequence: int
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    command: str
    response: str = ""
    status_word: str = ""
    status_meaning: str = ""
    elapsed_ms: float = 0.0
    policy: str = "allowed"
    write_class: bool = False
    note: str | None = None

    @field_serializer("timestamp")
    def _serialize_timestamp(self, value: datetime) -> str:
        return _iso_z(value)


class WarningEntry(Model):
    category: str
    message: str
    detail: str | None = None


class AnalysisReport(Model):
    schema_version: Literal["sca.report/v1"] = "sca.report/v1"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    app_version: str = __version__
    read_only: Literal[True] = True
    offline: Literal[True] = True
    redacted: bool = True
    reader: ReaderInfo | None = None
    card: CardInfo = Field(default_factory=CardInfo)
    atr: AtrInfo | None = None
    applications: list[ApplicationInfo] = Field(default_factory=list)
    files: list[FileEntry] = Field(default_factory=list)
    network: NetworkInfo = Field(default_factory=NetworkInfo)
    services: dict[str, ServiceTable] = Field(default_factory=dict)
    security: list[SecurityMetadata] = Field(default_factory=list)
    apdu_log: list[ApduLogEntry] = Field(default_factory=list)
    warnings: list[WarningEntry] = Field(default_factory=list)
    errors: list[WarningEntry] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_serializer("generated_at")
    def _serialize_generated_at(self, value: datetime) -> str:
        return _iso_z(value)


def _iso_z(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
