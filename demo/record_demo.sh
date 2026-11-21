#!/usr/bin/env bash
# One-command launcher for recording the CMPE 253 Track A offline terminal demo.
# Runs Scenario 1 (Single-IP) followed by Scenario 2 (Rotating Proxy + URI/JA4)
# with clean pauses tailored for Option B (silent screen recording + voiceover).
#
# Usage:
#   ./demo/record_demo.sh          # Full recording pacing (--delay 0.35, ~3.5 min)
#   ./demo/record_demo.sh --fast   # Fast dry-run test (--delay 0.05, ~15 sec)

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="/Users/sp1ffygeek/venvs/nanolm/bin/python"
DELAY="0.35"
PAUSE_BETWEEN=5

if [[ "${1:-}" == "--fast" ]]; then
  DELAY="0.05"
  PAUSE_BETWEEN=2
fi

cd "$PROJECT_DIR"

safe_clear() {
  if [[ -t 1 && -n "${TERM:-}" ]]; then
    clear
  fi
}

safe_clear
echo "=========================================================================="
echo "  CMPE 253 Track A: Offline ML WAF Evasion vs. Stateful Telemetry Demo"
echo "  Strictly Offline Replay | Zero Live Cloudflare Probing"
echo "=========================================================================="
echo ""
for i in 3 2 1; do
  printf "\rStarting Scenario 1 in %d..." "$i"
  sleep 1
done
printf "\rStarting Scenario 1 now.   \n\n"

echo ">>> SCENARIO 1: Single-IP Black-Box SQLi Mutation Loop (LR Surrogate)"
echo ">>> Command: python demo/run_demo.py --model logistic_regression --seed-idx 1 --delay ${DELAY}"
echo ""
"$PYTHON_BIN" demo/run_demo.py --model logistic_regression --seed-idx 1 --delay "$DELAY"

echo ""
echo "--------------------------------------------------------------------------"
echo "  Scenario 1 Complete. Switching to Scenario 2 (Rotating Proxies) in ${PAUSE_BETWEEN}s..."
echo "--------------------------------------------------------------------------"
sleep "$PAUSE_BETWEEN"

safe_clear
echo "=========================================================================="
echo "  SCENARIO 2: Residential Proxy Rotation + Multi-Signal (URI, JA4) Defense"
echo "  Command: python demo/run_demo.py --model logistic_regression --seed-idx 1 --proxy-rotation --delay ${DELAY}"
echo "=========================================================================="
echo ""
"$PYTHON_BIN" demo/run_demo.py --model logistic_regression --seed-idx 1 --proxy-rotation --delay "$DELAY"

echo ""
echo "=========================================================================="
echo "  Demo Complete (100% Offline, Reproducible). Safe to stop recording."
echo "=========================================================================="
