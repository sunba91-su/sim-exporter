# SIM Card Analyzer (SCA)

Read-only, offline-first inspection of SIM/USIM/ISIM/UICC cards over PC/SC, with a
machine-friendly CLI and a 16-pane Textual console.

SCA is designed for operators, lab engineers, and developers who need evidence rather
than guesses: every readable file is reported separately from the standard filesystem
model, every APDU is policy-gated before transmission, and public identifiers are
redacted by default.

> **Read-only by default.** Normal analysis never sends a write-class APDU.
> v0.3.0 adds registry-scoped TUI CRUD with decoded editors, ADM authorization,
> backups, and read-back verification, plus the guarded raw APDU editor. These can
> permanently alter or destroy a card. There is still no automatic PIN/ADM recovery,
> credential retry loop, or secret extraction feature. Connections use
> `SCARD_LEAVE_CARD` by default; active card reset requires `--reset-card`.

## Verified baseline

- Fedora Linux 44 x86_64
- Python 3.14.10
- pcsc-lite 2.4.1 / ccid 1.7.1
- PySCard 2.2.2, pyscard 2.2.2, Textual 8.2.8
- Alcor Micro AU9540 (`058f:9540`), PC/SC reader name `Alcor Micro AU9540 00 00`
- Card present, ATR visible:
  `3B 9F 96 80 1F 87 80 31 E0 73 FE 21 1B 67 4A 4C 75 30 37 02 59 BF`
- T=0 is the verified card protocol. PySCard protocol integer `1` is T=0.

At the time of this delivery another user-run PC/SC client (`pySim-shell.py -p 0`) held
the card, so a live SCA `connect()` returned
`SCARD_E_SHARING_VIOLATION (0x8010000B)`. Reader discovery, card presence, ATR
discovery, and the typed diagnostic are verified live. Close the other PC/SC client,
rerun `sca doctor`, then `sca card atr` / `sca card info` for the live card conversation.
This is documented in [`docs/hardware.md`](docs/hardware.md).

## Install

One command installs/checks the complete Fedora and Python environment, creates the
virtual environment, installs runtime and development dependencies, runs diagnostics,
tests, lint, type checking, and builds a wheel:

```bash
./setup.sh
```

Useful variants:

```bash
./setup.sh --yes          # non-interactive Fedora package installation
./setup.sh --skip-system  # no RPM installation; validate local system packages
./setup.sh --skip-tests   # install only
./setup.sh --skip-build   # skip wheel creation
./setup.sh --help
```

`scripts/install-fedora.sh` remains as a backward-compatible alias for `setup.sh`.
Normal application execution does **not** require root; `setup.sh` uses `sudo` only
when missing Fedora system packages need to be installed.

Manual Python-only setup:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/sca doctor
```

## Quick start

```bash
sca doctor
sca readers list
sca card atr
sca card info
sca applications list
sca filesystem scan
sca network analyze
sca services usim
sca services isim
sca security metadata
sca report generate --format markdown --output reports/latest.md
sca tui
```

Machine-readable output:

```bash
sca --format json card info
sca card info --format json
sca filesystem scan --format json
```

All report and card commands accept `--reader`, `--protocol`, `--timeout`,
`--redact/--no-redact`, and `--offline`. See [`docs/cli-reference.md`](docs/cli-reference.md).

## Guarded raw APDU editor

> **DESTRUCTIVE.** This sends arbitrary APDUs exactly once. It can create, update, or
> delete card data, terminate files, or brick a card. It does not back up or undo.

Read-only APDUs need no special gate:

```bash
sca apdu send 00B0000000 --format json
```

Write-class APDUs require **all** of:

```bash
SCA_ENABLE_WRITES=1 \
sca apdu send 00D6000002AABB \
  --enable-writes \
  --confirm-write "I UNDERSTAND THE RISK" \
  --yes
```

- `SCA_ENABLE_WRITES=1` in the environment
- `--enable-writes`
- exact phrase `I UNDERSTAND THE RISK`
- interactive TTY confirmation, or explicit `--yes`
- one APDU per invocation; no batch mode
- no automatic 6C retry or GET RESPONSE following unless `--follow`
- VERIFY/CHANGE/auth/key command payloads are redacted in logs

In the TUI, write-class APDUs open a destructive-operation confirmation modal. Set
`SCA_ENABLE_WRITES=1` before launching `sca tui`.

## TUI CRUD

Launch with writes enabled:

```bash
SCA_ENABLE_WRITES=1 sca tui
```

Filesystem Explorer → select a registry file → **Edit**, **Create**, or **Delete**.

- Edit supports decoded editors for SPN, PNN, OPL, SPDI, PLMN/ACT lists, EHPLMN,
  UST/EST/IST, LI, and ISIM DOMAIN, with validated raw-hex fallback.
- Create is available only for `NOT_FOUND` registry entries at their standard FID.
- Delete is available only for existing registry files.
- Every mutation requires the ADM secret, exact phrase `I UNDERSTAND THE RISK`, and
  a confirmation modal.
- A local backup is written under `reports/backups/` before updates/deletes.
- Updates are read back and compared; a mismatch is reported as unverified. SCA does
  not automatically roll back.
- No arbitrary FIDs, DF/ADF creation, or protected identifier editing.
- `63CX` aborts without retry; SCA never stores or logs the ADM.

## Hardware-free demo and CI

A deterministic mock UICC ships in the package:

```bash
SCA_BACKEND=mock sca card info
SCA_BACKEND=mock sca tui
```

The mock includes the Shatel fixture profile used by the tests:

- SPDI: `432-08`, `432-20`, `432-01`
- PNN: `smart SHATELmobile+`, `smart SHATELmobile`, `smart Shatel Mobile`
- OPL: 432-20 → record 1, 432-11 → record 2, 432-35 → record 3
- USIM/ISIM/ISD discovery via EF.DIR
- Verified T=0 SELECT/GET RESPONSE chaining

## What it analyzes

- MF: EF.ICCID, EF.DIR, EF.PL, EF.UMPC
- USIM: EF.SPN, EF.AD, EF.LI, EF.UST, EF.EST, EF.PNN, EF.OPL, EF.SPDI,
  EF.PLMNwAcT, EF.HPLMNwAcT, EF.OPLMNwAcT, EF.EHPLMN, EF.EHPLMNPI
- ISIM: EF.IST, EF.DOMAIN, EF.P-CSCF, and generic EF.IMSConfigData TLV inspection
- ATR, FCP, lifecycle, file descriptors, record metadata, security attributes
- Service tables (SST/UST/EST/IST) with unknown/reserved bits explicit
- Offline MCC/MNC operator hints and PNN/OPL correlation
- Sanitized APDU timing, status words, and policy decisions

It does not read authentication keys, protected cryptographic material, private
identities, location caches, or SMS content.

## Quality gate

```text
339 passed
86.54% coverage (measured modules; TUI excluded)
Ruff: All checks passed
mypy: Success: no issues found in 56 source files
```

Run it yourself:

```bash
make check
make coverage
```

## Architecture

```text
CLI / TUI / Exporters
        │
CardAnalyzer ── FilesystemBrowser / Discovery / Decoders
        │
CardSession (serialized) ── read-only allowlist
        └── one-shot raw write path ── explicit write authorization + confirmation
        │
PC/SC backend (PySCard)  or  deterministic mock backend
```

See [`docs/architecture.md`](docs/architecture.md) for module responsibilities and
the default read-only safety boundary plus the guarded raw write path.

## Documentation

- [Installation](docs/installation.md)
- [Quick start](docs/quickstart.md)
- [Architecture](docs/architecture.md)
- [Hardware compatibility and verification](docs/hardware.md)
- [APDU engine and policy](docs/apdu.md)
- [Filesystem discovery](docs/filesystem.md)
- [CLI reference](docs/cli-reference.md)
- [TUI guide](docs/tui-guide.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Security model and identity model](docs/security.md)
- [Offline installation](docs/offline.md)
- [Developer contribution guide](docs/contributing.md)
- [Testing and coverage](docs/testing.md)
- [Known limitations](docs/limitations.md)
- [Standards references](docs/standards.md)

## Sample report

A sanitized report generated from the deterministic mock profile is available at
[`reports/sample-report.md`](reports/sample-report.md) and
[`reports/sample-report.json`](reports/sample-report.json). It contains no real
subscriber data.

## License

MIT. See `pyproject.toml`. Standards remain the property of their respective bodies.
