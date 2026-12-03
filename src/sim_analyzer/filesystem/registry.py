from __future__ import annotations

from sim_analyzer.filesystem.models import FileDefinition
from sim_analyzer.models import FileStructure

MF_FILES = (
    FileDefinition("EF.ICCID", 0x2FE2, "MF", FileStructure.TRANSPARENT, "iccid", size=10),
    FileDefinition("EF.DIR", 0x2F00, "MF", FileStructure.LINEAR_FIXED, "ef_dir", record_length=0),
    FileDefinition("EF.PL", 0x2F05, "MF", FileStructure.LINEAR_FIXED, "language", record_length=2),
    FileDefinition("EF.UMPC", 0x2F08, "MF", FileStructure.TRANSPARENT, "umpc", size=5),
)

USIM_FILES = (
    FileDefinition("EF.SPN", 0x6F46, "USIM", FileStructure.TRANSPARENT, "spn", size=17),
    FileDefinition("EF.AD", 0x6FAD, "USIM", FileStructure.TRANSPARENT, "ad", size=4),
    FileDefinition("EF.LI", 0x6F05, "USIM", FileStructure.TRANSPARENT, "language", size=2),
    FileDefinition("EF.UST", 0x6F38, "USIM", FileStructure.TRANSPARENT, "ust", size=11),
    FileDefinition("EF.EST", 0x6F56, "USIM", FileStructure.TRANSPARENT, "est", size=9),
    FileDefinition("EF.PNN", 0x6FC5, "USIM", FileStructure.LINEAR_FIXED, "pnn", record_length=24),
    FileDefinition("EF.OPL", 0x6FC6, "USIM", FileStructure.LINEAR_FIXED, "opl", record_length=8),
    FileDefinition("EF.SPDI", 0x6FCD, "USIM", FileStructure.TRANSPARENT, "spdi"),
    FileDefinition("EF.PLMNwAcT", 0x6F60, "USIM", FileStructure.LINEAR_FIXED, "plmn_act", record_length=5),
    FileDefinition("EF.HPLMNwAcT", 0x6F61, "USIM", FileStructure.LINEAR_FIXED, "plmn_act", record_length=5),
    FileDefinition("EF.OPLMNwAcT", 0x6F62, "USIM", FileStructure.LINEAR_FIXED, "plmn_act", record_length=5),
    FileDefinition("EF.EHPLMN", 0x6F7B, "USIM", FileStructure.LINEAR_FIXED, "plmn", record_length=3),
    FileDefinition("EF.EHPLMNPI", 0x6FDB, "USIM", FileStructure.TRANSPARENT, "ehplmnpi", size=1),
)

ISIM_FILES = (
    FileDefinition("EF.IST", 0x6F07, "ISIM", FileStructure.TRANSPARENT, "ist", size=1),
    FileDefinition("EF.DOMAIN", 0x6F03, "ISIM", FileStructure.TRANSPARENT, "domain"),
    FileDefinition("EF.P-CSCF", 0x6F09, "ISIM", FileStructure.LINEAR_FIXED, "pcscf"),
    FileDefinition("EF.IMSConfigData", 0x6FF8, "ISIM", FileStructure.BER_TLV, "imsconfig"),
)

REGISTRY: dict[str, tuple[FileDefinition, ...]] = {
    "MF": MF_FILES,
    "USIM": USIM_FILES,
    "ISIM": ISIM_FILES,
    "ISD": (),
}


def registry_for(app: str) -> tuple[FileDefinition, ...]:
    return REGISTRY.get(app.upper(), ())


def get_definition(app: str, name: str) -> FileDefinition | None:
    for definition in registry_for(app):
        if definition.name == name:
            return definition
    return None


def all_definitions() -> list[FileDefinition]:
    return [definition for definitions in REGISTRY.values() for definition in definitions]
