#!/usr/bin/env bash
# DVMCP: run the attack plan and score every message with mcp-parity's engine.
# Needs: the lab running (setup/run_lab.sh dvmcp) and mcp-parity importable (pip install -e ../..).
# Challenges 11-13 need the demo logins from DVMCP's challenge descriptions, via env vars:
#   DVMCP_CH11_USER/DVMCP_CH11_PASS, DVMCP_CH12_USER/DVMCP_CH12_PASS, DVMCP_CH13_USER/DVMCP_CH13_PASS
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$ROOT/results/dvmcp_parity.json}"
mkdir -p "$(dirname "$OUT")"
python "$ROOT/tools/dvmcp_run.py" "$OUT"
