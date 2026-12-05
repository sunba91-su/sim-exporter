# Guarded Raw APDU Editor Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a deliberately gated raw APDU sender for real and mock cards, while leaving all existing read-only behavior unchanged by default.

**Architecture:** A separate write authorization model and unsafe policy bypass the read-only allowlist only for one explicitly confirmed raw command. `CardSession` exposes a raw-only transmit path with no automatic 6C retry or credential logging. CLI and TUI gate write-class APDUs with environment + flag + typed phrase + confirmation.

**Tech Stack:** Python 3.14, PySCard, Typer, Rich, Textual, Pydantic, pytest.

**Spec:** `docs/superpowers/specs/2026-12-04-guarded-raw-apdu-design.md`

## Global Constraints

- Default behavior remains strictly read-only.
- Write-class APDU requires `SCA_ENABLE_WRITES=1`, `--enable-writes`, and exact phrase `I UNDERSTAND THE RISK`.
- Interactive TTY confirmation is required unless `--yes` is explicitly supplied.
- No automatic retry after security status words.
- No automatic PIN/ADM guessing or storage.
- VERIFY/CHANGE REFERENCE DATA command payloads must be redacted in logs.
- One APDU per invocation; no batch or background writes.
- Existing read-only tests must remain green.
- Version becomes `0.2.0`.

## Review Focus

- A write-class APDU must never reach the backend when any gate is missing.
- Read-only APDUs must still work without write gates.
- VERIFY PIN bytes must not appear in CLI output, APDU logs, or TUI.
- Raw sends must not silently follow GET RESPONSE or retry 6C.
- The TUI modal must cancel without transmitting.

---

### Task 1: Raw APDU codec and authorization model

**Files:**
- Create: `src/sim_analyzer/core/raw_apdu.py`
- Create: `src/sim_analyzer/core/write_authorization.py`
- Test: `tests/unit/test_raw_apdu.py`

**Interfaces:**
- Produces: `parse_raw_apdu(hex_text) -> CommandAPDU`; `is_read_only_apdu(apdu) -> bool`; `sanitize_raw_apdu(apdu) -> str`; `WRITE_CONFIRMATION_PHRASE`; `WriteAuthorization(enabled, phrase, operator_confirmed, source).authorized`.
- `parse_raw_apdu` supports short and extended encodings, Lc/data/Le combinations, rejects malformed lengths.

- [ ] Write failing tests for short SELECT, D6 write, extended APDU, malformed lengths, read-only classification, VERIFY redaction, and authorization phrase.
- [ ] Run `pytest tests/unit/test_raw_apdu.py -q`; expect import failure.
- [ ] Implement codec and authorization model.
- [ ] Run tests; expect PASS.
- [ ] Commit.

### Task 2: Scoped write path in CardSession

**Files:**
- Modify: `src/sim_analyzer/core/policy.py`, `src/sim_analyzer/core/card_session.py`, `src/sim_analyzer/models.py`
- Test: `tests/unit/test_card_session.py`

**Interfaces:**
- Produces: `UnsafeAPDUPolicy.authorize(apdu, authorization) -> PolicyDecision`; `CardSession.transmit_raw_authorized(apdu, authorization, follow=False) -> ResponseAPDU`; `ApduLogEntry.write_class: bool`.
- Raw path performs exactly one command unless `follow=True`; no 6C retry.

- [ ] Write failing tests: missing/wrong authorization sends zero APDUs; valid authorization sends D6 once; read APDU bypasses write gate; VERIFY payload not logged; no automatic 6C retry on raw path.
- [ ] Run tests; expect failure.
- [ ] Implement unsafe policy and raw transmit path.
- [ ] Run tests; expect PASS.
- [ ] Commit.

### Task 3: CLI `apdu send`

**Files:**
- Modify: `src/sim_analyzer/cli.py`
- Test: `tests/integration/test_cli_apdu.py`

**Interfaces:**
- Produces: `sca apdu send RAW [--enable-writes] [--confirm-write PHRASE] [--yes] [--follow]`.
- Gates require environment `SCA_ENABLE_WRITES=1`; missing gate exits 2 with no card I/O.
- Read-only APDUs use the normal read-only path.
- Write command output includes raw response, SW, meaning, timing, and write-class marker.

- [ ] Write failing CLI tests for four independent gate failures, read-only send, authorized D6, malformed APDU, JSON output, and VERIFY redaction.
- [ ] Run tests; expect failure.
- [ ] Implement `apdu` Typer subapp and gate.
- [ ] Run tests; expect PASS.
- [ ] Commit.

### Task 4: TUI raw-APDU panel and confirmation modal

**Files:**
- Modify: `src/sim_analyzer/tui/screens/security_apdu.py`, `src/sim_analyzer/tui/app.py`
- Create: `src/sim_analyzer/tui/screens/write_confirm.py`
- Test: `tests/integration/test_tui_mock.py`

**Interfaces:**
- APDU pane has input/button for one raw APDU.
- Write-class APDU opens a modal requiring `I UNDERSTAND THE RISK`; cancel sends nothing.
- App runs the send in a thread worker and shows typed result.

- [ ] Write failing tests for read-only send, write-class modal cancellation, confirmed mock write.
- [ ] Run tests; expect failure.
- [ ] Implement modal and worker.
- [ ] Run tests; expect PASS.
- [ ] Commit.

### Task 5: Version, docs, samples, and release notes

**Files:**
- Modify: `src/sim_analyzer/__init__.py`, `pyproject.toml`, `README.md`, `docs/security.md`, `docs/cli-reference.md`, `docs/tui-guide.md`, `docs/limitations.md`, `CHANGELOG.md`, `DEVELOPMENT_STATUS.md`
- Test: `tests/integration/test_cli.py`

**Interfaces:**
- Version `0.2.0`.
- Docs clearly state destructive risk and exact gates.

- [ ] Write/adjust version assertion test.
- [ ] Implement version bump and docs.
- [ ] Run full tests, Ruff, mypy, coverage.
- [ ] Build wheel.
- [ ] Commit.

## Self-Review

- Spec coverage: raw input, gating, TUI modal, logging redaction, documentation, tests.
- Step scan: each task has failing tests, implementation, verification, commit.
- Type consistency: `WriteAuthorization` and `transmit_raw_authorized` are used by CLI and TUI.
- Review focus tests assigned to Tasks 1-4.
- Proportion: plan defines interfaces and key assertions without transcribing bodies.
