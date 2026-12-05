# CLI Reference

Entry point: `sca` (also `python -m sim_analyzer`).

## Global options

```text
--reader TEXT          Reader name or index
--protocol TEXT        T=0, T=1, or auto (default auto)
--timeout INTEGER      Operation timeout budget in ms (default 10000; advisory with PySCard)
--verbose, -v          Increase verbosity
--debug                Debug logging
--redact/--no-redact   Redact public identifiers (default redact)
--offline/--no-offline Offline is mandatory; disabling is rejected
--reset-card           Actively reset the card on connect (default: leave card untouched)
--format, -f TEXT      rich or json for most commands; reports also csv/markdown/html
```

Global options may appear before a command. Leaf commands also accept `--format` for
convenience, e.g. `sca card info --format json`. Leaf commands reject unsupported formats
instead of silently printing Rich output; use `report generate` for CSV/Markdown/HTML.

## Commands

| Command | Purpose |
|---|---|
| `sca` | Show help |
| `sca tui` | Launch Textual console |
| `sca doctor` | OS/dependency/PCSC/reader/card/ATR checks |
| `sca readers list` | List readers and presence |
| `sca card info` | Full analysis snapshot |
| `sca card atr` | Connect and parse ATR |
| `sca applications list` | EF.DIR/known-AID discovery |
| `sca filesystem tree` | Verified filesystem tree |
| `sca filesystem scan` | Verified file inventory |
| `sca network analyze` | PLMN/PNN/OPL/SPDI/ACT analysis |
| `sca services usim` | UST/EST summary |
| `sca services isim` | IST summary |
| `sca security metadata` | Access/lifecycle metadata |
| `sca report generate` | Write sanitized report |
| `sca report compare` | Diff two JSON reports |
| `sca apdu send` | Guarded one-shot raw APDU sender |
| `sca version` | Version and schema |

## Machine-readable examples

```bash
sca readers list --format json
sca card atr --format json
sca filesystem scan --format json
sca --format json card info
sca report generate --format json --output reports/card.json
sca report compare reports/a.json reports/b.json --format json
```

Errors in JSON mode retain a typed shape:

```json
{
  "category": "sharing",
  "message": "Sharing violation. (0x8010000B)",
  "hint": "Reader/card is in use by another PC/SC client",
  "scard_code": "0x8010000B"
}
```

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | success |
| 2 | usage/config/export/report validation |
| 3 | no reader or PC/SC unavailable |
| 4 | no card or unpowered |
| 5 | card/protocol/communication/file error |
| 6 | APDU policy violation |

## Guarded raw APDU editor

Read-only APDUs need no write gate:

```bash
sca apdu send 00B0000000 --format json
sca apdu send 00C000002C --follow
```

Write-class APDUs require every gate:

```bash
SCA_ENABLE_WRITES=1 \
sca apdu send 00D6000002AABB \
  --enable-writes \
  --confirm-write "I UNDERSTAND THE RISK" \
  --yes
```

- `SCA_ENABLE_WRITES=1`
- `--enable-writes`
- exact phrase `I UNDERSTAND THE RISK`
- interactive TTY confirmation, or `--yes`
- one APDU per invocation
- no automatic 6C retry; `--follow` opts into GET RESPONSE
- VERIFY/CHANGE/auth/key payloads are sanitized in logs/output

> This is destructive. SCA does not back up, validate, or undo raw writes.

## Reports

`sca report generate` supports JSON, CSV, Markdown, and HTML. Default output goes to
`reports/sca-<timestamp>.<ext>`. `--stdout` prints the report instead of writing a file.
Redaction is on by default. `--no-redact` is available for local analysis.

## Environment

- `SCA_BACKEND=mock` or `demo` selects the deterministic mock card.
- `SCA_PYSIM_PATH` is not required; the pySim bridge is optional and lazy.

## Examples with sanitized values

```text
USIM/EF.SPN     READABLE   "SHATEL mobile"
USIM/EF.UST     READABLE   service table, 10 bytes
USIM/EF.PNN     READABLE   10 records, 3 populated
USIM/EF.OPL     READABLE   432-20 -> record 1, 432-11 -> record 2, 432-35 -> record 3
USIM/EF.SPDI    READABLE   432-08, 432-20, 432-01
ISIM/EF.DOMAIN  READABLE   ims.mnc008.mcc432.3gppnetwork.org
```
