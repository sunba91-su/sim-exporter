# TUI Guide

Launch:

```bash
sca tui
SCA_BACKEND=mock sca tui   # hardware-free demo
```

The interface uses a dark infrastructure-console layout: navigation sidebar, header,
scrollable content, and footer. Card operations run in a background worker, so the UI
remains responsive while scanning or when the card is removed.

## Screens

1. Dashboard — snapshot, health, key hints
2. Reader Management — reader, USB, protocol, card, ATR
3. Card Information — ICCID (redacted), lifecycle, memory, applications
4. ATR Analyzer — raw fields, interface bytes, historical bytes, TCK, warnings
5. Application Browser — USIM/ISIM/ISD/unknown applications
6. Filesystem Explorer — filterable tree, metadata, decoded content, raw hex
7. File Inspector — selected file details
8. Network Analyzer — SPN, PNN, OPL, SPDI, PLMN lists
9. USIM Services — UST/EST service numbers and names
10. ISIM Services — IST service numbers and names
11. Security Metadata — lifecycle/access metadata, no inferred permissions
12. APDU Monitor — policy-approved commands, SW, timing, sanitized responses, and
    guarded raw APDU sender
13. Diagnostics — doctor checks, analysis warnings/errors
14. Reports — JSON/Markdown/CSV/HTML export
15. Settings — active configuration and read-only guarantees
16. About & Docs — standards, identity model, safety, shortcuts

## Keyboard

| Key | Action |
|---|---|
| F1 | Help/About |
| F2 | Dashboard |
| F3 | Filesystem Explorer |
| F4 | Network Analyzer |
| F5 | Refresh scan |
| F6 | Service Analyzer |
| F7 | APDU Monitor |
| F8 | Export Markdown report |
| Ctrl+Q | Quit |

Navigation also works by selecting sidebar entries.

## Guarded raw APDU sender

The APDU Monitor includes one raw APDU input and a send button.

- Read-only APDUs are sent immediately.
- Write-class APDUs require `SCA_ENABLE_WRITES=1` before launching the TUI and then a
  destructive-operation modal with the exact phrase `I UNDERSTAND THE RISK`.
- Cancel/escape sends nothing.
- VERIFY/CHANGE/auth/key payloads are redacted from the status/log display.
- One APDU is sent exactly once; there is no batch mode, automatic 6C retry, or implicit
  GET RESPONSE following.
- Raw writes can brick a card and are not backed up or reversible.

## Registry CRUD

Filesystem Explorer → select a file → Edit / Create / Delete.

- Update: decoded JSON or raw hex, ADM prompt, phrase confirmation, local backup,
  UPDATE BINARY/UPDATE RECORD, then read-back verification.
- Create: only for a `NOT_FOUND` registry definition; uses its standard FID, structure,
  size, and record metadata. No arbitrary FID entry.
- Delete: existing registry files only; attempts a backup, verifies absence with 6A82.
- All mutations require `SCA_ENABLE_WRITES=1`, a hidden ADM1 (default) or PIN1 secret,
  and `I UNDERSTAND THE RISK`.
- Bad ADM/`63CX` aborts immediately with no retry.
- Backup files are local under `reports/backups/`.
- A failed read-back is reported as unverified; SCA does not automatically roll back.
- The ADM is hidden, held only for the operation, and never logged.

## Filesystem explorer

- Tree is grouped by MF/USIM/ISIM and shows status markers.
- Filter input matches path, filename, or status.
- Selecting a file updates metadata, decoded content, and raw hex.
- `readable`, `confirmed`, `restricted`, `not_found`, `model_only`, and `unknown` remain
  visually distinct.

## Reports

The Reports pane writes to the configured `reports/` directory. Exports are local and
redacted according to the current configuration. No file is uploaded.

## Failure states

- No reader/card: dashboard shows the typed error; navigation still works.
- Card removal during scan: worker reports the error; next F5 retries from a fresh session.
- Sharing violation: clear hint that another PC/SC client holds the card.

## Concurrency

The app uses one card session and a re-entrant session lock. Worker threads cannot
interleave SELECT/READ state. UI widgets are only updated on the Textual main thread.
