#!/usr/bin/env bash
# Compact 2-scenario offline replay launcher (Single-IP + Rotating Proxy).
#
# Usage:
#   ./demo/record_demo.sh          # Standard replay pacing (--delay 0.35)
#   ./demo/record_demo.sh --fast   # Fast dry-run (--delay 0.05)

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-$PROJECT_DIR/.venv}"
VENV_PYTHON_SPEC="${VENV_PYTHON_SPEC:->=3.12}"  # requirements.txt pins numpy 2.5.x (Python 3.12+)
PYTHON_BIN="$VENV_DIR/bin/python"
DELAY="0.35"
PAUSE_BETWEEN=4

if [[ "${1:-}" == "--fast" ]]; then
  DELAY="0.05"
  PAUSE_BETWEEN=1
fi

safe_clear() {
  if [[ -t 1 && -n "${TERM:-}" ]]; then
    clear
  fi
}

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

safe_clear
"$PYTHON_BIN" demo/run_demo.py --model logistic_regression --seed-idx 1 --delay "$DELAY"
sleep "$PAUSE_BETWEEN"

safe_clear
"$PYTHON_BIN" demo/run_demo.py --model logistic_regression --seed-idx 1 --proxy-rotation --delay "$DELAY"
