#!/usr/bin/env bash
# 4-Act Offline Edge ML WAF Audit & Stateful Telemetry Workbench Launcher.
#
# Usage:
#   ./demo/run_waf_audit.sh          # Full presentation pacing (~3 min 35 sec)
#   ./demo/run_waf_audit.sh --fast   # Fast dry-run verification (~18 sec)

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="/Users/sp1ffygeek/venvs/nanolm/bin/python"

cd "$PROJECT_DIR"
exec "$PYTHON_BIN" demo/demo_showcase.py "$@"
