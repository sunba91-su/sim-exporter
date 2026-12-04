# SIM Card Analyzer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a read-only, offline-first SIM/USIM/UICC analyzer with a PySCard backend, rigorous decoders, CLI, Textual TUI, reports, and a hardware-free test suite.

**Architecture:** A Pydantic data model sits above a serialized card-I/O layer. PC/SC and mock backends implement one narrow transport interface; an APDU policy gate rejects non-read commands before transmission; card-session orchestration discovers applications/files and feeds pure decoders; CLI, TUI, and exporters consume the same immutable analysis snapshot.

**Tech Stack:** Python 3.14, PySCard/PC/SC, Textual, Rich, Typer, Pydantic v2, pytest, pytest-cov, Ruff, mypy, Hatchling.

**Spec:** User's SIM Card Analyzer specification (supplied in the session, sections 1-29).

## Global Constraints

- Version 1 is strictly read-only at the APDU engine boundary.
- No network access, telemetry, external APIs, or runtime downloads.
- Public identifiers (ICCID, IMSI, MSISDN) are redacted by default in logs/reports.
- Never brute-force file identifiers or security credentials.
- Do not claim the currently registered network from card-only evidence.
- Distinguish standard-model files from physically verified files.
- Python 3.14.10, Fedora 44 x86_64, pcsc-lite 2.4.1, pyscard 2.2.2.
- AU9540 reader VID:PID `058f:9540`; T=0 verified.
- Verified ATR: `3B 9F 96 80 1F 87 80 31 E0 73 FE 21 1B 67 4A 4C 75 30 37 02 59 BF`
- Verified MF select response: `62 2A 82 02 78 21 83 02 3F 00 A5 09 80 01 71 83 04 00 03 9E 98 8A 01 05 8C 04 26 1A 00 00 C6 0C 90 01 60 83 01 01 83 01 81 83 01 0A`
- Shatel fixtures from the spec must become decoder tests.

## Review Focus

- A card yanked during a multi-step read must produce a typed error and leave shared state usable.
- A reader held by another PC/SC client must yield a clear sharing-violation diagnostic, not a traceback.
- Unknown TLV/FCP/record encodings must be preserved and flagged, never truncated silently.
- Three-digit MNCs, filler nibbles, and unused `FF` records must decode correctly.
- Redaction must apply recursively to nested report data and APDU logs.

---

### Task 1: Project Bootstrap and Domain Models

**Files:**
- Create: `pyproject.toml`, `requirements.txt`, `.gitignore`, `Makefile`, `README.md`
- Create: `src/sim_analyzer/__init__.py`, `__main__.py`, `config.py`, `exceptions.py`
- Create: `src/sim_analyzer/models.py`
- Test: `tests/unit/test_config.py`

**Interfaces:**
- Produces: `AppConfig` (reader, protocol, timeout, retries, redact, offline), `AnalysisReport`, `ReaderInfo`, `CardInfo`, `ApplicationInfo`, `FileNode`, `FileReadResult`, `DecodedValue`, typed exception hierarchy rooted at `SCAError`.

- [ ] Write config/model tests for defaults, redaction flag, protocol normalization (`T=0` -> `"T=0"`), and JSON-serializable report.
- [ ] Run `pytest tests/unit/test_config.py -v`; expect import failure first.
- [ ] Implement package metadata, models, exceptions, config.
- [ ] Run tests; expect PASS.
- [ ] Commit bootstrap.

### Task 2: APDU Engine, Status Words, and Safety Policy

**Files:**
- Create: `src/sim_analyzer/core/status_words.py`, `apdu.py`, `policy.py`
- Test: `tests/unit/test_apdu.py`, `test_status_words.py`, `test_policy.py`

**Interfaces:**
- Produces: `CommandAPDU(cla, ins, p1, p2, data=b"", le=None).to_bytes()`, `ResponseAPDU(data, sw1, sw2)` with `.status_word`, `.is_success`; `decode_status_word`; `APDUPolicy.authorize(apdu)` raising `PolicyViolationError`; `GET_RESPONSE` chaining helper.

- [ ] Test exact MF select bytes, short/extended encoding, Le/Lc rules, SW `9000/61XX/6CXX/9FXX/6282/6982/6985/6A82/6A86/6D00/6E00`, and rejection of UPDATE/STORE/VERIFY/INTERNAL AUTHENTICATE.
- [ ] Run tests; expect failures.
- [ ] Implement serialization, status decoding, command-class allowlist (READ/GET RESPONSE/SELECT/STATUS only; no MANAGE CHANNEL/PIN/authentication).
- [ ] Run tests; expect PASS.
- [ ] Commit APDU layer.

### Task 3: ATR, BER-TLV, and FCP Parsing

**Files:**
- Create: `src/sim_analyzer/core/atr.py`, `tlv.py`, `fcp.py`
- Test: `tests/unit/test_atr.py`, `test_tlv.py`, `test_fcp.py`

**Interfaces:**
- Produces: `parse_atr(bytes|hex) -> AtrInfo`; `parse_tlv(data) -> list[Tlv]` preserving unknown tags; `parse_fcp(data) -> FcpInfo` with size, FID, SFI, descriptor, record length/count, lifecycle, security attributes.

- [ ] Test verified ATR indicators (T=0, 3.7 MHz-ish negotiation fields, checksum/RFU warnings), BER-TLV long lengths/nesting/truncation, and verified MF FCP values (`7821`, `3F00`, lifecycle `05`, UICC characteristics `71`, memory `9E98`).
- [ ] Run tests; expect failures.
- [ ] Implement parsers without inferring vendor/chip names.
- [ ] Run tests; expect PASS.
- [ ] Commit parsers.

### Task 4: Transport Backends and Card Sessions

**Files:**
- Create: `src/sim_analyzer/core/backend.py`, `reader.py`, `connection.py`, `card_session.py`
- Create: `tests/mocks/mock_backend.py`
- Test: `tests/unit/test_reader.py`, `test_card_session.py`, `tests/integration/test_mock_flow.py`

**Interfaces:**
- Produces: `CardBackend` protocol with `list_readers`, `connect`, `transmit`, `disconnect`, `atr`; `PcscBackend`; `MockCardBackend`; `CardSession.lock` serializing operations, `select_file`, `select_application`, `read_binary`, `read_record`, `get_response`, `snapshot`.

- [ ] Test no-reader/no-card/card-removed/protocol-mismatch mapping, retry bounds, exclusive/shared connection, T=0 integer normalization, and lock serialization.
- [ ] Run tests; expect failures.
- [ ] Implement lazy PySCard import, PC/SC error translation, recovery, retry policy, and deterministic mock card fixture.
- [ ] Run tests; expect PASS.
- [ ] Commit transport.

### Task 5: Pure Decoders

**Files:**
- Create: `src/sim_analyzer/decoders/iccid.py`, `plmn.py`, `services.py`, `network.py`, `generic.py`
- Create: `src/sim_analyzer/data/mcc_mnc.json`, `src/sim_analyzer/data/usim_services.json`, `isim_services.json`
- Test: `tests/unit/test_decoders.py`

**Interfaces:**
- Produces: `decode_iccid`, `decode_plmn`, `decode_xplmn_act`, `decode_spdi`, `decode_pnn_record`, `decode_opl_record`, `decode_service_table`, `correlate_pnn_opl`, `decode_imsi_domain`.

- [ ] Test Shatel fixtures: ICCID BCD, 432-08/20/01 SPDI, PNN names, OPL ranges, 3-digit MNCs, filler nibbles, unused records, service tables.
- [ ] Run tests; expect failures.
- [ ] Implement nibble-swapped BCD, GSM 7-bit/network-name decoding, ACT bits, nested TLV, and offline operator labels.
- [ ] Run tests; expect PASS.
- [ ] Commit decoders.

### Task 6: Filesystem Registry, Discovery, and Browser

**Files:**
- Create: `src/sim_analyzer/filesystem/models.py`, `registry.py`, `discovery.py`, `browser.py`
- Test: `tests/unit/test_filesystem.py`

**Interfaces:**
- Produces: standard file registry by application, `ApplicationDiscovery` (EF.DIR + AID probes), `FilesystemBrowser.scan`, `PathResolver`, status enum `MODEL_ONLY|CONFIRMED|READABLE|RESTRICTED|UNKNOWN|NOT_FOUND`.

- [ ] Test EF.DIR TLV parse, AID selection, FCP metadata, READ BINARY/records, restricted/not-found handling, and no brute force.
- [ ] Run tests; expect failures.
- [ ] Implement registry and verified-vs-model status tracking.
- [ ] Run tests; expect PASS.
- [ ] Commit filesystem layer.

### Task 7: Application Analysis Orchestration

**Files:**
- Create: `src/sim_analyzer/applications/uicc.py`, `sim.py`, `usim.py`, `isim.py`, `analyzer.py`
- Test: `tests/unit/test_applications.py`, `tests/integration/test_analysis_snapshot.py`

**Interfaces:**
- Produces: `CardAnalyzer.analyze(progress=None) -> AnalysisReport`; application analyzers for MF, USIM, ISIM, security domains; public-file allowlists.

- [ ] Test application discovery against mock (USIM/ISIM/ISD), file reads, network correlation, service summaries, errors isolated per file, and no secret files read.
- [ ] Run tests; expect failures.
- [ ] Implement orchestration and per-file error capture.
- [ ] Run tests; expect PASS.
- [ ] Commit analysis pipeline.

### Task 8: Redaction, Security Metadata, and pySim Adapter

**Files:**
- Create: `src/sim_analyzer/security/redaction.py`, `metadata.py`, `policy.py`
- Create: `src/sim_analyzer/integrations/pysim_adapter.py`
- Test: `tests/unit/test_redaction.py`, `test_security.py`

**Interfaces:**
- Produces: `Redactor(redact=True).redact(obj)`, `SecurityMetadata.from_fcp`, `safe_apdu_summary`; optional `PySimAdapter` that imports pySim lazily and does not require it at runtime.

- [ ] Test recursive redaction, stable fingerprints, APDU data sanitization, security attribute description, and adapter absence handling.
- [ ] Run tests; expect failures.
- [ ] Implement redaction and metadata.
- [ ] Run tests; expect PASS.
- [ ] Commit security layer.

### Task 9: Reports and Exporters

**Files:**
- Create: `src/sim_analyzer/exporters/base.py`, `json_exporter.py`, `csv_exporter.py`, `markdown_exporter.py`, `html_exporter.py`, `compare.py`
- Create: `src/sim_analyzer/data/report.schema.json`
- Test: `tests/unit/test_exporters.py`, `test_compare.py`

**Interfaces:**
- Produces: `export_report(report, format, path, redact=True)`, versioned JSON schema `sca.report/v1`, `compare_reports(a,b) -> ReportDiff`.

- [ ] Test JSON schema version, CSV flattening, sanitized markdown/html escaping, redaction, deterministic diffs.
- [ ] Run tests; expect failures.
- [ ] Implement all exporters and comparison.
- [ ] Run tests; expect PASS.
- [ ] Commit reporting.

### Task 10: CLI and Doctor

**Files:**
- Create: `src/sim_analyzer/cli.py`, `doctor.py`
- Test: `tests/integration/test_cli.py`

**Interfaces:**
- Produces: Typer app registered as `sca`; all spec commands/options; JSON stdout mode; exit codes `0 OK`, `2 usage/config`, `3 no reader`, `4 no card`, `5 card error`, `6 policy`.

- [ ] Test `--help`, version, doctor with no hardware, readers list JSON, mock-backed card/report commands, invalid format.
- [ ] Run tests; expect failures.
- [ ] Implement commands and graphical-free fallbacks.
- [ ] Run tests; expect PASS.
- [ ] Commit CLI.

### Task 11: Textual TUI

**Files:**
- Create: `src/sim_analyzer/tui/app.py`, `styles.tcss`, `screens/*.py`, `widgets/*.py`
- Test: `tests/unit/test_tui_imports.py`, `tests/integration/test_tui_mock.py`

**Interfaces:**
- Produces: `SCAApp` with 16/required screens, navigation, worker-thread card scans, serialized session use, key bindings F1-F8/Ctrl+Q, export action.

- [ ] Test screen imports, bindings, mock startup, no blocking card worker, error state.
- [ ] Run tests; expect failures.
- [ ] Implement screens using shared report state and Rich renderables.
- [ ] Run tests; expect PASS.
- [ ] Commit TUI.

### Task 12: Packaging, Documentation, Hardware Verification, and Status

**Files:**
- Create: `scripts/install-fedora.sh`, `scripts/doctor.sh`, `docs/*`, `DEVELOPMENT_STATUS.md`, `CHANGELOG.md`, `reports/.gitkeep`
- Modify: `README.md`
- Test: full suite, Ruff, mypy, build/install, optional hardware test.

- [ ] Write install/doctor scripts with Fedora, dependency, PC/SC, venv, test, and diagnostic stages.
- [ ] Write installation/quickstart/architecture/hardware/APDU/filesystem/CLI/TUI/troubleshooting/security/offline/contributing/testing/limitations docs.
- [ ] Run `pytest --cov`, `ruff check`, `mypy src`, `pip install -e .`, `sca doctor`, `sca readers list`.
- [ ] Run opt-in read-only hardware checks if the card becomes available; record exact output.
- [ ] Generate sanitized sample report.
- [ ] Update status with verified vs blocked items and final coverage.
- [ ] Commit delivery.

## Self-Review

- Spec coverage: each spec section maps to Tasks 1-12. Equipment identity education is a documentation section in Task 12; no spoofing code exists.
- Step scan: every task contains test-first steps, an implementation step, verification, and commit.
- Type consistency: `AnalysisReport` is the single snapshot type used by exporters, CLI, and TUI; backend protocol and session signatures match Tasks 4-7.
- Review Focus tests are assigned to Tasks 2, 4, 5, 6, and 8.
- Proportion: tasks describe interfaces and fixtures, not full implementation bodies.
