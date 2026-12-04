from __future__ import annotations

import json
from functools import lru_cache
from importlib.resources import files
from typing import Literal

from sim_analyzer.exceptions import MalformedDataError
from sim_analyzer.models import ServiceEntry, ServiceTable

TableName = Literal["SST", "UST", "EST", "IST"]


@lru_cache(maxsize=4)
def _load_table(name: TableName) -> dict[int, str]:
    filename = {
        "SST": "sim_services.json",
        "UST": "usim_services.json",
        "EST": "est_services.json",
        "IST": "isim_services.json",
    }[name]
    path = files("sim_analyzer.data").joinpath(filename)
    payload = json.loads(path.read_text(encoding="utf-8"))
    return {int(key): str(value) for key, value in payload.items()}


def _to_bytes(data: bytes | bytearray | str) -> bytes:
    if isinstance(data, str):
        try:
            return bytes.fromhex(data.replace(" ", ""))
        except ValueError as exc:
            raise MalformedDataError(f"Invalid service-table hex: {exc}") from exc
    return bytes(data)


def decode_service_table(data: bytes | bytearray | str, table: TableName) -> ServiceTable:
    raw = _to_bytes(data)
    mapping = _load_table(table)
    name = {
        "SST": "SIM Service Table",
        "UST": "USIM Service Table",
        "EST": "USIM Enabled Service Table",
        "IST": "ISIM Service Table",
    }[table]
    standard = "3GPP TS 31.103" if table == "IST" else "3GPP TS 51.011 / 31.102"
    entries: list[ServiceEntry] = []
    available_count = 0
    enabled_count = 0
    for byte_index, byte in enumerate(raw):
        for bit in range(8):
            number = byte_index * 8 + bit + 1
            is_set = bool(byte & (1 << bit))
            label = mapping.get(number)
            unknown = label is None
            reserved = bool(label and "RFU" in label.upper())
            entry = ServiceEntry(
                number=number,
                name=label or f"Unknown service {number}",
                available=is_set,
                enabled=is_set if table == "EST" else None,
                reserved=reserved,
                unknown=unknown,
                description=label,
                standard=standard,
            )
            entries.append(entry)
            if is_set:
                available_count += 1
                if table == "EST":
                    enabled_count += 1
    return ServiceTable(
        name=name,
        raw=raw.hex().upper(),
        standard=standard,
        entries=entries,
        available_count=available_count,
        enabled_count=enabled_count,
    )
