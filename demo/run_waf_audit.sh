#!/usr/bin/env bash
# 4-Act Offline Edge ML WAF Audit & Stateful Telemetry Workbench Launcher.
# Creates a repo-local .venv with uv on first run if one does not exist.
#
# Usage:
#   ./demo/run_waf_audit.sh          # Full presentation pacing (about 4 min 45 sec of pauses)
#   ./demo/run_waf_audit.sh --fast   # Fast dry-run verification (about 15 sec)

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-$PROJECT_DIR/.venv}"
VENV_PYTHON_SPEC="${VENV_PYTHON_SPEC:->=3.12}"  # requirements.txt pins numpy 2.5.x (Python 3.12+)
PYTHON_BIN="$VENV_DIR/bin/python"

cd "$PROJECT_DIR"

if [[ ! -x "$PYTHON_BIN" ]]; then
  if ! command -v uv >/dev/null 2>&1; then
    echo "error: uv is required to create $VENV_DIR (https://docs.astral.sh/uv/)" >&2
    exit 1
  fi
  echo "Creating virtual environment at $VENV_DIR" >&2
  uv venv "$VENV_DIR" --python "$VENV_PYTHON_SPEC"
  uv pip install --python "$PYTHON_BIN" -r requirements.txt
fi

exec "$PYTHON_BIN" demo/demo_showcase.py "$@"
