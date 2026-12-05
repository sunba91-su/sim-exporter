# Developer Contribution Guide

## Principles

1. Read-only is non-negotiable.
2. Test-first for behavior changes.
3. Keep card I/O behind `CardSession`; never call PySCard from a decoder or pane.
4. Do not infer physical existence from the registry.
5. Do not log or export raw public identifiers by default.
6. Keep analysis fully offline.

## Setup

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -e ".[dev]"
make check
```

## Layout

```text
src/sim_analyzer/
  core/            APDU, ATR, TLV, FCP, policy, backend, session
  filesystem/      registry, EF.DIR discovery, bounded browser
  applications/    orchestration and app summaries
  decoders/        pure ICCID/PLMN/network/service decoders
  security/        redaction, metadata, policy
  exporters/       JSON/CSV/Markdown/HTML/diff
  tui/             Textual app, 16 panes, styles
  testing/         installable mock backend
tests/
  unit/            pure and mock-backed behavior
  integration/     CLI/TUI/full mock flows
```

## TDD

For a new behavior:

1. Add a failing test with the exact expected value.
2. Run it and verify it fails for the intended reason.
3. Implement the minimum.
4. Run the targeted test, then the full suite.
5. Run Ruff and mypy.

## Adding a file decoder

- Add a `FileDefinition` to `filesystem/registry.py`.
- Add a pure decoder under `decoders/`.
- Add fixtures from a sanitized source.
- Add browser dispatch and tests.
- Never add secret-bearing files.

## Adding an APDU

- Add a constructor to `CommandAPDU`.
- Add the instruction to `ALLOWED_INS` only if read-only.
- Add a policy test proving allowed behavior and another proving forbidden classes.
- Add a mock response and session test.

## Reports

Update `report.schema.json` and exporter tests when adding report fields. Keep schema
versioning explicit (`sca.report/v1`).

## Code quality

```bash
make lint
make typecheck
make test
make coverage
```

Coverage gate: 85% across measured modules. TUI is excluded from line coverage but has
Textual integration tests.

## Commits

Use focused commits, e.g.:

```text
feat: add EF.OPL correlation
fix: correct 3-digit MNC filler handling
docs: document sharing-violation recovery
```

## Hardware

Do not run write experiments on production operator cards. Physical integration tests
remain opt-in and read-only. Raw-write behavior is covered against the mock and the
destructive CLI/TUI gates; `SCA_HARDWARE=1` never enables writes.

If testing the raw editor on a programmable lab UICC, use a disposable card, authorize
manually, and expect no backup or undo from SCA.

```bash
SCA_HARDWARE=1 .venv/bin/python -m pytest -m hardware
```
