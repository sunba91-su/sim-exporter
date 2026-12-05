# Changelog

All notable changes to SIM Card Analyzer are documented here.
Format follows Keep a Changelog; versioning follows Semantic Versioning.

## [0.3.0] - 2026-12-05

### Added

- Registry-scoped TUI CRUD: Edit, Create, Delete in Filesystem Explorer.
- Decoded editors for SPN, PNN, OPL, SPDI, PLMN/ACT lists, EHPLMN, UST/EST/IST, LI,
  and ISIM DOMAIN, with raw-hex fallback.
- ADM verification modal; hidden secret, no storage, no automatic retry.
- Local backups under `reports/backups/` before update/delete when readable.
- Read-back verification for update/create and absence verification for delete.
- TUI create only for `NOT_FOUND` registry definitions; no arbitrary FIDs.

### Security

- Every CRUD mutation requires `SCA_ENABLE_WRITES=1`, exact confirmation phrase, ADM,
  and a modal confirmation.
- No automatic rollback.

### Changed

- Version bumped to 0.3.0.
- 339 automated tests, 86.54% measured coverage, Ruff and mypy clean.

## [0.2.0] - 2026-12-05

### Added

- Guarded one-shot raw APDU editor: `sca apdu send`.
- Write-class APDUs require `SCA_ENABLE_WRITES=1`, `--enable-writes`, the exact phrase
  `I UNDERSTAND THE RISK`, and TTY confirmation or `--yes`.
- TUI APDU Monitor raw input with destructive-operation confirmation modal.
- Raw APDU parser for short and extended encodings.
- One-shot raw transmit path with no automatic 6C retry and optional GET RESPONSE.
- Write-class markers in APDU logs, TUI, JSON, CSV, Markdown, and HTML reports.
- VERIFY/CHANGE REFERENCE DATA payload redaction.
- `--follow` for explicit raw GET RESPONSE handling.

### Security

- Default `CardSession.transmit()` remains allowlisted read-only.
- `transmit_raw_authorized()` is separate and requires a valid `WriteAuthorization`.
- No automatic PIN/ADM guessing, storage, retry, backup, or undo.

### Changed

- Version bumped to 0.2.0.
- 309 automated tests, 87.01% measured coverage, Ruff and mypy clean.

## [0.1.0] - 2026-12-03

### Added

- Read-only APDU engine with serialized card sessions and a hard policy gate.
- PC/SC backend for PC/SC readers including the Alcor Micro AU9540.
- T=0/T=1 negotiation, ATR parsing, GET RESPONSE chaining, and `6Cxx` retry.
- BER-TLV, FCP, EF.DIR, application discovery, and bounded filesystem registry.
- ICCID, PLMN, PNN, OPL, SPDI, SPN, service-table, and IMS-domain decoders.
- Shatel fixture coverage for 432-08/20/01 SPDI, PNN/OPL correlation, and USIM files.
- Recursive redaction of ICCID/IMSI/MSISDN and APDU payloads by default.
- JSON, CSV, Markdown, and standalone HTML reports with `sca.report/v1` schema.
- Report comparison with deterministic file/network/service diffs.
- Typer CLI with all requested commands, machine-readable JSON, and typed exit codes.
- 16-pane Textual TUI with background scanning and a filterable filesystem tree.
- Installable deterministic mock card backend (`SCA_BACKEND=mock`).
- Consolidated `setup.sh` for complete Fedora/Python setup, diagnostics, tests, lint,
  type checking, and wheel build.
- Legacy Fedora installer alias, doctor script, Makefile, and comprehensive documentation.
- 274 automated tests and 86.90% line/branch coverage across measured modules.

### Security

- No write, PIN, ADM, authentication, applet, cloning, or secret-extraction path.
- APDU policy rejects mutating/authentication classes before the backend sees them.
- Cards are not reset by default; `--reset-card` is an explicit opt-in.
- No telemetry, cloud calls, or normal-runtime network access.

### Fixed after independent review

- PC/SC defaults to `SCARD_LEAVE_CARD`; reset is opt-in and documented.
- OPL correlation preserves physical record numbers and leaves blank records blank.
- Partial/truncated reads are flagged and no longer reported as fully readable.
- Access-denied status words are distinguished from transport/card-removal errors.
- Failed SELECTs no longer update session state; disconnect clears selection state.
- Failed rescans clear stale TUI snapshots and selected-file details.
- Redaction traverses all report sections, nested models, fields, and sensitive files.
- Markdown escapes card-controlled HTML; CSV neutralizes spreadsheet formulas.
- Non-JSON formats are rejected for commands that only render Rich/JSON output.
- Lenient TLV parsing handles truncated length fields; PC/SC creation errors are typed.
- `SCA_PYSIM_PATH` is honored; mock doctor runs do not require host `pcscd`.

### Known limitations

- Current live hardware verification is blocked by another PC/SC client holding the
  card (`sharing violation 0x8010000B`). Reader and ATR discovery are verified.
- The registered network cannot be inferred from standalone card reads.
- EF.IMSConfigData and some optional files are parsed generically rather than fully
  semantically decoded.
