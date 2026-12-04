# Quick Start

This walkthrough uses a physical card when available and the deterministic mock
otherwise. Values from the mock/Shatel fixture are examples, not universal card data.

## 1. Doctor

```bash
sca doctor
sca --format json doctor
```

Expected healthy checks: `python`, `pyscard`, `pydantic`, `pcsc`, `reader`, `card`,
`atr`. A sharing violation is displayed as a typed diagnostic with SCARD code
`0x8010000B`; close any other PC/SC client (for example `pySim-shell`) and rerun.

## 2. Reader and ATR

```bash
sca readers list
sca card atr --format json
```

The AU9540 should appear with USB `058F:9540`, `card_present: true`, and the verified
ATR. The parser reports direct convention, T=0, historical bytes, TCK, Fi/Di, and
warnings without inventing a vendor or chip name.

## 3. Full analysis

```bash
sca card info
sca applications list
sca filesystem scan
sca filesystem tree
sca network analyze
sca services usim
sca services isim
sca security metadata
```

`filesystem scan` distinguishes:

- `readable` — selected and read successfully
- `confirmed` — selected, but no data read
- `restricted` — SELECT/READ denied
- `not_found` — the card explicitly returned 6A82
- `model_only` — present in the standard registry but not scanned
- `unknown` — another status prevented a conclusion

A model definition is never reported as physical existence.

## 4. Reports

```bash
sca report generate --format markdown --output reports/latest.md
sca report generate --format json --output reports/latest.json
sca report generate --format html --output reports/latest.html --no-redact
sca report compare reports/before.json reports/after.json
```

Reports are redacted by default. Use `--no-redact` only for local analysis of public
subscriber identifiers. Protected secrets are never read.

## 5. TUI

```bash
sca tui
```

Keys: F1 help, F2 dashboard, F3 filesystem, F4 network, F5 refresh, F6 services,
F7 APDU monitor, F8 export, Ctrl+Q quit.

Card work runs in a background worker. The UI remains responsive during scans, card
removal, or a reader error.

## 6. Hardware-free demo

```bash
SCA_BACKEND=mock sca card info
SCA_BACKEND=mock sca tui
```

The mock exercises the same APDU policy, session serialization, discovery, decoders,
and exporters as a physical card.
