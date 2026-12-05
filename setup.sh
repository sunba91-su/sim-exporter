#!/usr/bin/env bash
#
# SIM Card Analyzer — complete local setup.
#
# Installs system and Python requirements, creates the virtual environment,
# installs SCA in editable mode, runs diagnostics, tests, lint, type checking,
# and builds a wheel. Normal execution does not require root; sudo is used only
# when missing Fedora system packages must be installed.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ASSUME_YES=0
INSTALL_SYSTEM=1
RUN_TESTS=1
BUILD_WHEEL=1

usage() {
  cat <<'EOF'
Usage: ./setup.sh [OPTIONS]

Options:
  -y, --yes          Install missing Fedora packages without prompting
      --skip-system  Do not install/check system RPMs (PC/SC checks still run)
      --skip-tests   Skip pytest, Ruff, and mypy
      --skip-build   Skip wheel build
  -h, --help         Show this help

Environment:
  PYTHON=python3.14  Python interpreter used for the virtual environment
EOF
}

while (($#)); do
  case "$1" in
    -y|--yes) ASSUME_YES=1 ;;
    --skip-system) INSTALL_SYSTEM=0 ;;
    --skip-tests) RUN_TESTS=0 ;;
    --skip-build) BUILD_WHEEL=0 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

log()  { printf '\n\033[1;36m[SCA]\033[0m %s\n' "$*"; }
warn() { printf '\n\033[1;33m[SCA] WARNING:\033[0m %s\n' "$*" >&2; }
fail() { printf '\n\033[1;31m[SCA] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

PYTHON_BIN="${PYTHON:-python3}"
have "$PYTHON_BIN" || fail "$PYTHON_BIN is required"
"$PYTHON_BIN" - <<'PY' || fail "Python 3.14 or newer is required"
import sys
if sys.version_info < (3, 14):
    print(f"Found Python {sys.version.split()[0]}; SCA requires >= 3.14")
    raise SystemExit(1)
PY
log "Python: $("$PYTHON_BIN" -c 'import sys; print(sys.version.split()[0])')"

if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  log "Distribution: ${PRETTY_NAME:-unknown}"
  if [[ "${ID:-}" != "fedora" ]]; then
    warn "This setup script is tuned for Fedora; continuing with generic checks"
  fi
fi

if [[ "$INSTALL_SYSTEM" -eq 1 ]]; then
  if have rpm && [[ "${ID:-}" == "fedora" ]]; then
    REQUIRED_PACKAGES=(
      pcsc-lite
      pcsc-lite-ccid
      pcsc-lite-devel
      pcsc-tools
      opensc
      gcc
      swig
      redhat-rpm-config
      python3-devel
      python3-pip
    )
    MISSING_PACKAGES=()
    for package in "${REQUIRED_PACKAGES[@]}"; do
      rpm -q "$package" >/dev/null 2>&1 || MISSING_PACKAGES+=("$package")
    done
    if ((${#MISSING_PACKAGES[@]})); then
      log "Missing Fedora packages: ${MISSING_PACKAGES[*]}"
      SUDO=()
      if ((EUID != 0)); then
        have sudo || fail "sudo is required to install missing system packages"
        SUDO=(sudo)
      fi
      if [[ "$ASSUME_YES" -eq 1 ]]; then
        "${SUDO[@]}" dnf install -y "${MISSING_PACKAGES[@]}"
      else
        read -r -p "Install missing packages with dnf? [y/N] " answer
        [[ "$answer" =~ ^[Yy]$ ]] || fail "Install the packages above, then rerun ./setup.sh"
        "${SUDO[@]}" dnf install -y "${MISSING_PACKAGES[@]}"
      fi
    else
      log "Fedora system packages are present"
    fi
  else
    warn "Automatic RPM installation skipped (not Fedora or rpm unavailable)"
  fi
fi

have pcscd || fail "pcscd is not installed; install pcsc-lite and rerun"
have pcsc_scan || warn "pcsc_scan is not installed (optional diagnostic aid)"
if have systemctl; then
  if systemctl is-active --quiet pcscd 2>/dev/null; then
    log "pcscd: active"
  else
    log "pcscd: inactive or socket-activated on demand"
  fi
fi

if [[ ! -d "$ROOT/.venv" ]]; then
  log "Creating virtual environment at .venv"
  "$PYTHON_BIN" -m venv --system-site-packages "$ROOT/.venv"
else
  log "Using existing virtual environment at .venv"
fi

PY="$ROOT/.venv/bin/python"
SCA="$ROOT/.venv/bin/sca"
[[ -x "$PY" ]] || fail "Virtual environment is missing $PY"

log "Installing Python requirements"
"$PY" -m pip install --upgrade pip
"$PY" -m pip install "hatchling>=1.27" "editables>=0.5"
"$PY" -m pip install --no-build-isolation -e "$ROOT[dev]"
hash -r 2>/dev/null || true

log "Verifying Python imports"
"$PY" - <<'PY' || fail "A required Python package is not importable"
from importlib.metadata import PackageNotFoundError, version

import smartcard  # noqa: F401  PySCard import check
import pydantic  # noqa: F401
import pytest  # noqa: F401
import rich  # noqa: F401
import textual  # noqa: F401
import typer  # noqa: F401

for package in ("pyscard", "pydantic", "textual", "typer", "rich", "pytest"):
    try:
        print(f"{package} {version(package)}")
    except PackageNotFoundError:
        print(f"{package} present (version metadata unavailable)")
PY

log "SCA version"
"$SCA" version

log "Running doctor (hardware sharing/card errors are reported, not fatal)"
if ! "$SCA" doctor; then
  warn "Doctor reported an unhealthy environment; inspect the checks above"
  warn "Reader/card access can be blocked by another PC/SC client"
fi

if [[ "$RUN_TESTS" -eq 1 ]]; then
  log "Running automated tests"
  "$PY" -m pytest
  log "Running Ruff"
  "$PY" -m ruff check src tests
  log "Running mypy"
  "$PY" -m mypy src
else
  log "Test/lint/typecheck steps skipped (--skip-tests)"
fi

if [[ "$BUILD_WHEEL" -eq 1 ]]; then
  log "Building wheel (isolated build disabled; hatchling is a dev dependency)"
  (cd "$ROOT" && "$PY" -m build --no-isolation --wheel)
fi

log "Setup complete"
printf '%s\n' \
  "  CLI:   $SCA" \
  "  TUI:   $SCA tui" \
  "  Demo:  SCA_BACKEND=mock $SCA card info" \
  "  Doctor:$SCA doctor"
