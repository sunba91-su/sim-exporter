# Changelog

All notable changes to SIM Card Analyzer are documented here.
Format follows Keep a Changelog; versioning follows Semantic Versioning.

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
- Fedora installer, doctor script, Makefile, and comprehensive documentation.
- 255 automated tests and 86.96% line/branch coverage across measured modules.

### Security

- No write, PIN, ADM, authentication, applet, cloning, or secret-extraction path.
- APDU policy rejects mutating/authentication classes before the backend sees them.
- No telemetry, cloud calls, or normal-runtime network access.

### Known limitations

- Current live hardware verification is blocked by another PC/SC client holding the
  card (`sharing violation 0x8010000B`). Reader and ATR discovery are verified.
- The registered network cannot be inferred from standalone card reads.
- EF.IMSConfigData and some optional files are parsed generically rather than fully
  semantically decoded.
