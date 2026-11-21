#!/usr/bin/env bash
# Launcher for the CMPE 253 Track A 4-Act Offline ML WAF Audit & Telemetry Workbench.
#
# Usage:
#   ./demo/record_demo.sh          # Full presentation pacing (~3 min 35 sec)
#   ./demo/record_demo.sh --fast   # Fast verification pacing (~18 sec)

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="/Users/sp1ffygeek/venvs/nanolm/bin/python"

cd "$PROJECT_DIR"
exec "$PYTHON_BIN" demo/demo_showcase.py "$@"
