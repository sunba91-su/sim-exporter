# Development Status

**Project:** SIM Card Analyzer (SCA)
**Version:** 0.3.0
**Date:** 2026-12-05
**Status:** Implemented and quality-gated; registry-scoped TUI CRUD and guarded raw APDU editor added. Live card conversation remains externally blocked.

## Workspace decision

`~/sim-lab` was inspected first. Its scripts (`sim_reader.py`, `sim_diagnostic.py`,
`sim_apdu_test.py`) and pySim checkout were preserved unchanged. The application was
built in the active repository:

```text
/home/mohammad/workstation/sunba91/github/sim-exporter
```

This keeps the deliverable in the checked-out project while reusing the verified
environment and fixtures.

## Phase status

| Phase | Status | Evidence |
|---|---|---|
| 1. Environment discovery | Complete | Fedora 44, Python 3.14.10, pyscard 2.2.2, pcsc-lite 2.4.1, AU9540, card present |
| 2. Architecture/models | Complete | Pydantic snapshot, typed errors, read-only config, policy boundary |
| 3. Core implementation | Complete | PC/SC + mock backends, serialized sessions, APDU/ATR/TLV/FCP |
| 4. SIM analysis | Complete | EF.DIR discovery, bounded filesystem, Shatel decoders, services/network |
| 5. User interfaces | Complete | Typer CLI, 16-pane Textual TUI, background workers |
| 6. Reporting | Complete | JSON/CSV/Markdown/HTML, schema v1, report diff, redaction |
| 7. Testing | Complete | 339 passed, 1 opt-in hardware test skipped, 86.54% measured coverage |
| 8. Delivery | Complete | Wheel, editable install, Fedora installer, docs, sample reports |

## Quality gate (actual output)

```text
$ .venv/bin/python -m pytest -q
339 passed, 1 skipped in 3.47s

$ .venv/bin/python -m pytest --cov=sim_analyzer ...
Required test coverage of 85.0% reached. Total coverage: 86.54%

$ .venv/bin/python -m ruff check src tests
All checks passed!

$ .venv/bin/mypy src
Success: no issues found in 56 source files

$ .venv/bin/python -m build --wheel
Successfully built sim_card_analyzer-0.3.0-py3-none-any.whl
```

Wheel contents are rebuilt for delivery and include data resources, `py.typed`, TUI
styles, and the installable mock backend.

## Independent review hardening

A fresh-context review found and this delivery fixed:

- unconditional card reset on connect → `SCARD_LEAVE_CARD` default, `--reset-card` opt-in
- OPL record-number misattribution → physical record numbers preserved
- transport failures mislabeled as `RESTRICTED` → typed propagation
- silent partial reads → `partial`, warnings, `CONFIRMED` not `READABLE`
- stale session selection state after failed SELECT/disconnect → cleared/guarded
- stale TUI snapshot after failed rescan → all panes and selection cleared
- shallow redaction → recursive model/file/field redaction
- Markdown HTML injection and CSV formula injection → escaped/neutralized
- misleading unsupported CLI formats → rejected per command
- truncated TLV length, PC/SC creation errors, `SCA_PYSIM_PATH`, mock doctor, model-only
  entries, and hardware-test FCP assertion → corrected

## Live hardware verification

Verified live:

- PC/SC reader: `Alcor Micro AU9540 00 00`
- USB: `058F:9540`
- Product: `EMV Smartcard Reader`
- Card present: true
- ATR visible through PC/SC:
  `3B9F96801F878031E073FE211B674A4C7530370259BF`
- `sca readers list` shows USB and presence
- `sca doctor` reports Python/PySCard/Pydantic/pcsc/reader OK and a typed card error
- Typed failure: `sharing` / `0x8010000B`, with actionable hint

Blocked:

- A user-run `pySim-shell.py -p 0` process (PID observed, own terminal) holds the card.
- SCA correctly refuses to disrupt it. `sca card atr` returns exit 5 and the typed
  sharing diagnostic.
- Full SCA T=0 conversation cannot be demonstrated until that client is closed.

To finish: close the other PC/SC client, then run:

```bash
sca doctor
sca card atr
sca card info
SCA_HARDWARE=1 .venv/bin/python -m pytest -m hardware
```

## Acceptance criteria

| Criterion | Status |
|---|---|
| Installs on target Fedora | Yes (editable + wheel) |
| AU9540 automatically detected | Yes |
| Physical card connect T=0 | Blocked by external sharing violation |
| ATR correctly parsed | Yes from verified fixture and live PC/SC ATR |
| Applications dynamically discovered | Yes (EF.DIR + known-AID fallback) |
| Public files read/decoded | Yes against deterministic mock; live read blocked |
| Model vs physical existence distinction | Yes (`MODEL_ONLY` vs `CONFIRMED/READABLE/...`) |
| Network analysis | Yes, Shatel fixtures pass |
| Service tables | Yes (SST/UST/EST/IST) |
| TUI non-blocking | Yes (thread worker + Textual integration tests) |
| CLI machine-readable | Yes |
| Local reports | Yes (sanitized samples included) |
| Sensitive IDs redacted | Yes by default |
| Default analysis read-only | Enforced at APDU policy boundary |
| Guarded raw writes | Environment + flag + phrase + confirmation; no auto retry |
| TUI registry CRUD | Edit/Create/Delete, ADM, backups, read-back verify |
| Tests pass | Yes, 339 passed |
| Documentation complete | Yes, `docs/` + README + status |

## Deliverables

- Source: `src/sim_analyzer/`
- CLI: `.venv/bin/sca`
- TUI: `.venv/bin/sca tui`
- Mock: `sim_analyzer.testing.mock_backend`
- CRUD service/encoders: `sim_analyzer.crud`
- Complete setup: `setup.sh`
- Fedora compatibility alias: `scripts/install-fedora.sh`
- Doctor helper: `scripts/doctor.sh`
- Tests: `tests/`
- Coverage: `htmlcov/`, `coverage.xml` (generated, ignored by git)
- Samples: `reports/sample-report.md`, `reports/sample-report.json`
- Docs: `docs/`
- Wheel: `dist/sim_card_analyzer-0.3.0-py3-none-any.whl`

## Important decisions (rulings)

- **Build in active repo, preserve `~/sim-lab`.** Avoided modifying user scripts and
  pySim. Cost if wrong: final code is not inside `~/sim-lab`; it is in the git repo.
- **Production mock backend.** Moved the deterministic mock into the installable package
  so CLI/TUI demos and tests use the same code path. Cost: a small test-support surface
  ships in the wheel.
- **TUI excluded from line coverage.** Behavior is exercised by Textual integration
  tests; core measured coverage remains above 85%. Cost: TUI statement coverage is not
  part of the numeric gate.
- **No process termination.** Did not kill the user-run pySim shell holding the card.
  Cost: full live read verification remains pending.
- **Generic IMSConfigData decode.** TLV is preserved and displayed generically rather
  than claiming a complete semantic decode. Cost: fewer decoded IMS fields.
- **E501 ignored in Ruff.** Embedded HTML/CSS and some long diagnostic strings are more
  readable unwrapped; all functional lint rules remain enabled.
- **Raw APDU editor after explicit approval.** User selected the highest-risk write
  surface. It is default-off, one-shot, and confirmation-gated; no backup/undo or
  automatic credential retry exists. Cost if wrong: an authorized operator can brick a
  card.
- **Registry-scoped TUI CRUD after explicit approval.** User chose decoded CRUD with ADM
  over arbitrary FIDs. Create is limited to missing registry files; delete to existing
  registry files. Backups are best-effort and read-back failures do not auto-rollback.

## Next steps

1. Close `pySim-shell.py` or any other PC/SC client.
2. Run the four live verification commands above.
3. Optionally capture a fresh real-card report with `--no-redact` locally, then keep it
   private; never commit unsanitized reports.
4. Only on a disposable lab UICC, test raw writes with a full backup and explicit
   authorization. SCA cannot undo a raw write.
