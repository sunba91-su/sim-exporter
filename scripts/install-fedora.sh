#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSUME_YES=0
if [[ "${1:-}" == "--yes" || "${1:-}" == "-y" ]]; then
  ASSUME_YES=1
fi

log() { printf '\n[SCA] %s\n' "$*"; }
fail() { printf '\n[SCA] ERROR: %s\n' "$*" >&2; exit 1; }

command -v python3 >/dev/null || fail "python3 is required"
PYVER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
log "Python ${PYVER} detected"
python3 - <<'PY' || fail "Python 3.14 or newer is required"
import sys
if sys.version_info < (3, 14):
    raise SystemExit(1)
PY

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  log "Distribution: ${PRETTY_NAME:-unknown}"
  [[ "${ID:-}" == "fedora" ]] || log "This installer targets Fedora; continuing with generic checks"
fi

REQUIRED=(pcsc-lite pcsc-lite-ccid pcsc-tools opensc gcc redhat-rpm-config python3-devel)
MISSING=()
if command -v rpm >/dev/null; then
  for package in "${REQUIRED[@]}"; do
    rpm -q "$package" >/dev/null 2>&1 || MISSING+=("$package")
  done
fi

if ((${#MISSING[@]})); then
  log "Missing system packages: ${MISSING[*]}"
  if [[ "$ASSUME_YES" -eq 1 ]]; then
    sudo dnf install -y "${MISSING[@]}"
  else
    read -r -p "Install missing packages with dnf? [y/N] " answer
    [[ "$answer" =~ ^[Yy]$ ]] || fail "Install the packages above, then rerun this script"
    sudo dnf install -y "${MISSING[@]}"
  fi
else
  log "Required Fedora packages are present"
fi

command -v pcscd >/dev/null || fail "pcscd is still missing"
if systemctl is-active --quiet pcscd 2>/dev/null; then
  log "pcscd is active"
else
  log "pcscd is not active; it is normally socket-activated on first PC/SC use"
fi

if [[ ! -d "$ROOT/.venv" ]]; then
  log "Creating virtual environment (system site packages enabled for PySCard)"
  python3 -m venv --system-site-packages "$ROOT/.venv"
fi

log "Installing Python dependencies"
"$ROOT/.venv/bin/python" -m pip install --upgrade pip
"$ROOT/.venv/bin/python" -m pip install -e "$ROOT[dev]"

log "Running diagnostics (hardware problems are reported, not fatal)"
"$ROOT/.venv/bin/sca" doctor || true

log "Running automated tests"
"$ROOT/.venv/bin/python" -m pytest

log "Running Ruff"
"$ROOT/.venv/bin/python" -m ruff check src tests

log "Running mypy"
"$ROOT/.venv/bin/python" -m mypy src

log "Installation complete"
log "CLI: $ROOT/.venv/bin/sca"
log "TUI: $ROOT/.venv/bin/sca tui"
