# Filesystem Discovery and Status Model

## Discovery

1. SELECT MF `3F00`, parse its FCP.
2. SELECT EF.DIR `2F00`; read available records.
3. Parse each application template, extract tag `4F` AID and optional tag `50` label.
4. SELECT each advertised AID and parse the returned FCP.
5. If EF.DIR is absent/restricted/empty, probe only the three known standard AIDs:
   USIM, ISIM, and Issuer Security Domain.
6. Restore MF selection.

There is no brute-force FID scan. The browser only selects files in the bundled
standard registry and applications advertised by the card.

## Status semantics

| Status | Meaning |
|---|---|
| `MODEL_ONLY` | Defined by the registry; no physical read was performed |
| `CONFIRMED` | SELECT succeeded; presence is physical |
| `READABLE` | Data was read successfully |
| `RESTRICTED` | SELECT/READ denied (for example 6982/6985) |
| `NOT_FOUND` | Card explicitly returned 6A82 |
| `UNKNOWN` | Other status prevented a conclusion |

A registry entry is never displayed as proof of existence. `sca filesystem tree` uses
the same verified snapshot as `scan`.

## Registered public files

### MF

- EF.ICCID `2FE2`
- EF.DIR `2F00`
- EF.PL `2F05`
- EF.UMPC `2F08`

### USIM

- EF.SPN `6F46`
- EF.AD `6FAD`
- EF.LI `6F05`
- EF.UST `6F38`
- EF.EST `6F56`
- EF.PNN `6FC5`
- EF.OPL `6FC6`
- EF.SPDI `6FCD`
- EF.PLMNwAcT `6F60`
- EF.HPLMNwAcT `6F61`
- EF.OPLMNwAcT `6F62`
- EF.EHPLMN `6F7B`
- EF.EHPLMNPI `6FDB`

### ISIM

- EF.IST `6F07`
- EF.DOMAIN `6F03`
- EF.P-CSCF `6F09`
- EF.IMSConfigData `6FF8` (generic BER-TLV inspection)

## Structure handling

FCP tag `82` determines transparent, linear-fixed, cyclic, BER-TLV, or DF structure.
Record files use record length and count from FCP when available. Transparent reads are
bounded to 4096 bytes per file. Record counts without FCP metadata are capped at 64 and
stop at the first absent record.

## Registry CRUD

The TUI Filesystem Explorer can edit, create, or delete only files in the standard
registry. Create is offered only for `NOT_FOUND` entries; delete only for present
entries. Updates support decoded JSON for SPN, PNN, OPL, SPDI, PLMN/ACT, EHPLMN,
UST/EST/IST, LI, and ISIM DOMAIN, plus raw hex for other registry files.

CRUD requires ADM, the write confirmation phrase, and `SCA_ENABLE_WRITES=1`. It stores
a local backup under `reports/backups/` before update/delete when content is readable,
then performs UPDATE BINARY/UPDATE RECORD/CREATE FILE/DELETE FILE and verifies the
result. There is no automatic rollback.

## Access restrictions

A failed SELECT or READ becomes `RESTRICTED` only for access-condition status words
(6982/6985/6986); it does not become a fabricated empty file. Transport/removal failures
propagate as typed errors. FCP security attributes are preserved as metadata. A
successful read does not prove update or administrative permission.

Partial reads are explicit: if fewer bytes/records are available than FCP/registry
expects, `partial=true`, a warning is attached, and the file is `CONFIRMED` rather than
`READABLE`. Transparent reads are capped at 4096 bytes; record scans without FCP metadata
are capped at 64 records. Both caps are reported.

## Secret-bearing files

EF.Ki, EF.Kc, EF.KcGPRS, EF.Keys, EF.IMPI/IMPU, location caches, SMS, and similar files
are not in the registry and are never selected by normal analysis.
