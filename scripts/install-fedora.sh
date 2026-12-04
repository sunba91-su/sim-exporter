#!/usr/bin/env bash
# Backward-compatible alias for the consolidated project setup script.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec "$ROOT/setup.sh" "$@"
