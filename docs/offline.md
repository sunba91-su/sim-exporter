# Offline Installation and Operation

SCA is offline-first. After installation it does not contact external APIs, send
telemetry, download resources, or require cloud/AI services.

## Runtime offline guarantees

- MCC/MNC data is bundled JSON.
- Service tables are bundled JSON.
- Reports are written locally.
- pySim is optional and never imported unless explicitly instantiated.
- No HTTP client dependency is present.
- `--offline` is enforced; `--no-offline` is rejected.

## Prepare an offline wheel bundle on a connected machine

Use the same Python version and architecture as the target (Python 3.14, x86_64):

```bash
mkdir -p offline/wheelhouse
python3 -m pip download --dest offline/wheelhouse \
  pyscard==2.2.2 pydantic typer rich textual
python3 -m pip download --dest offline/wheelhouse \
  pytest pytest-asyncio pytest-cov ruff mypy build hatchling editables
```

Build the SCA wheel:

```bash
python3 -m pip install build
python3 -m build --wheel
cp dist/*.whl offline/wheelhouse/
```

Copy `offline/` to the target.

## Install offline on the target

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/python -m pip install --no-index --find-links offline/wheelhouse \
  sim_card_analyzer-0.3.0-py3-none-any.whl
.venv/bin/sca version
```

System RPMs (pcsc-lite, ccid, PySCard prerequisites) must also be available offline via
a local Fedora mirror or cached RPMs.

## Air-gapped verification

```bash
.venv/bin/sca doctor
SCA_BACKEND=mock .venv/bin/sca card info
.venv/bin/sca report generate --format json --output reports/offline.json
```

No step requires network access.

## Optional pySim

If pySim is available locally:

```bash
export SCA_PYSIM_PATH="$HOME/sim-lab/pysim"
```

SCA still uses its own decoders and does not require pySim for normal reports. The bridge
is read-only and lazy.
