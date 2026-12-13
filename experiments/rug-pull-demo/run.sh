#!/usr/bin/env bash
# One command: venv + install from PyPI + measure 10 runs + show the demo.
# Add --record to also render demo.gif / demo.mp4.
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/python -m pip install -q --require-hashes -r requirements.txt
.venv/bin/python demo.py --runs 10 --json results/runs-10-local.json
.venv/bin/python demo.py
if [ "${1:-}" = "--record" ]; then
  .venv/bin/python record.py --results results/runs-10-local.json \
    --label "mcp-parity $(.venv/bin/python -c 'import importlib.metadata as m;print(m.version("mcp-parity"))') from PyPI"
fi
