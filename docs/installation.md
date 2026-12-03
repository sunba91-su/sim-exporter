# Installation Guide

## Target environment

Validated on Fedora 44 x86_64 with Python 3.14.10, pcsc-lite 2.4.1, ccid 1.7.1,
pyscard 2.2.2, Textual 8.2.8, and an Alcor Micro AU9540 reader.

## System packages

On Fedora:

```bash
sudo dnf install pcsc-lite pcsc-lite-ccid pcsc-tools opensc \
  gcc redhat-rpm-config python3-devel
```

`pcsc-lite` provides `pcscd`; `pcsc-lite-ccid` provides the USB CCID driver.
`pcsc-tools` is optional but useful for `pcsc_scan`.

Check:

```bash
pcscd --version
systemctl status pcscd --no-pager
pcsc_scan -r
```

`pcscd` is socket-activated on modern Fedora. It may show `inactive` as a socket unit
while the service is active once a client connects.

## Python environment

Use `--system-site-packages` so the distro PySCard installation remains visible, or
install `pyscard` into the virtual environment:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[dev]"
```

The runtime dependencies are:

- pyscard ≥ 2.2.2
- pydantic ≥ 2.11
- typer ≥ 0.15
- rich ≥ 13.9
- textual ≥ 1.0

Python 3.14 compatibility was validated for all of these versions.

## Fedora installer

```bash
./scripts/install-fedora.sh
```

The script:

1. Detects Fedora and Python.
2. Checks required RPMs.
3. Asks before installing missing packages.
4. Creates `.venv` with system site packages.
5. Installs the project editable.
6. Runs `sca doctor`.
7. Runs the test suite, Ruff, and mypy.
8. Prints CLI/TUI entry points.

Use `./scripts/install-fedora.sh --yes` for unattended dependency installation.

## Verify

```bash
.venv/bin/sca version
.venv/bin/sca readers list
.venv/bin/sca doctor
.venv/bin/sca card atr
```

`sca doctor` exits `0` when Python, PySCard, PC/SC, a reader, a card, and ATR parsing
all pass. It exits `3` for reader/PCSC availability problems and reports typed errors
without a traceback.

## Running without root

Normal analysis never requires root. The installer may use `sudo dnf` for system
packages, but `sca` itself runs as your user through `pcscd`.

## Uninstall

```bash
.venv/bin/python -m pip uninstall sim-card-analyzer
rm -rf .venv
```

Reports remain in `reports/` until you remove them.
