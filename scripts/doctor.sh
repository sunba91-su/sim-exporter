#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -x "$ROOT/.venv/bin/sca" ]]; then
  exec "$ROOT/.venv/bin/sca" doctor "$@"
fi
exec sca doctor "$@"
