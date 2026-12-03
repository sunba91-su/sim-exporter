# Testing and Coverage

## Run

```bash
make test
make coverage
make lint
make typecheck
```

## Current results

```text
255 passed, 1 opt-in hardware test skipped
86.96% total coverage (measured modules)
Ruff: All checks passed
mypy: Success: no issues found in 50 source files
```

Coverage reports:

- `htmlcov/index.html`
- `coverage.xml`
- terminal report via `pytest --cov`

The Textual package is excluded from line coverage but covered by integration tests that
mount the app, navigate keys, run background scans, filter the filesystem tree, and
export reports.

## Test organization

```text
tests/unit/
  config, APDU, status words, policy
  ATR, TLV, FCP
  reader/PCSC error translation (with fake PC/SC modules)
  card sessions and serialization
  ICCID/PLMN/PNN/OPL/SPDI/service decoders
  filesystem discovery/statuses
  applications and network summaries
  redaction/security
  exporters and report comparison
  edge cases
tests/integration/
  full mock T=0 flow
  CLI JSON and human paths, exit codes
  TUI startup, navigation, scan, filter, export
tests/mocks/
  compatibility re-export; canonical mock ships in sim_analyzer.testing
```

## Mock hardware

`MockCardBackend` provides:

- verified ATR and MF FCP
- EF.DIR with USIM/ISIM/ISD
- USIM SPN/UST/EST/PNN/OPL/SPDI/PLMN/EHPLMN
- ISIM DOMAIN/IST/P-CSCF
- T=0-style `61XX` + GET RESPONSE
- explicit not-found/restricted behavior
- card-removal injection and transmit latency for serialization tests

## Hardware tests

The hardware test module is opt-in and read-only:

```bash
SCA_HARDWARE=1 .venv/bin/python -m pytest -m hardware -v
```

It lists readers, connects, checks the ATR, and reads MF. It skips when no reader is
present or when `SCA_HARDWARE` is not set.

## Coverage meaning

The 85% gate covers meaningful core modules: APDU/policy, card session, ATR/TLV/FCP,
decoders, filesystem, analysis orchestration, security, exporters, CLI, and the mock.
The TUI uses behavior tests instead of line coverage. Hardware-only branches are
exercised through fake PC/SC objects plus the opt-in live test.
