#!/usr/bin/env bash
# Compact 2-scenario offline replay launcher (Single-IP + Rotating Proxy).
#
# Usage:
#   ./demo/record_demo.sh          # Standard replay pacing (--delay 0.35)
#   ./demo/record_demo.sh --fast   # Fast dry-run (--delay 0.05)

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="/Users/sp1ffygeek/venvs/nanolm/bin/python"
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

safe_clear
"$PYTHON_BIN" demo/run_demo.py --model logistic_regression --seed-idx 1 --delay "$DELAY"
sleep "$PAUSE_BETWEEN"

safe_clear
"$PYTHON_BIN" demo/run_demo.py --model logistic_regression --seed-idx 1 --proxy-rotation --delay "$DELAY"
