#!/usr/bin/env bash
# MCPGoat: record the upstream attack client's traffic for every level, then score it with
# mcp-parity's engine and group it per challenge.
# Needs: the lab running (setup/run_lab.sh mcpgoat), Node 22+ with the lab's npm deps installed
# in .cache/mcpgoat (npm ci), and mcp-parity importable.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
RES="$ROOT/results"; mkdir -p "$RES"
GOAT="${GOAT_URL:-http://127.0.0.1:7332/mcp}"
REC_PORT="${REC_PORT:-7400}"

ORIGIN="$(python -c "import sys,urllib.parse as u;p=u.urlparse(sys.argv[1]);print(f'{p.scheme}://{p.netloc}')" "$GOAT")"

record() {  # output.jsonl, then the attack client's extra argument (all | secure)
  python "$ROOT/tools/recorder.py" "$GOAT" "$REC_PORT" "$1" &
  local rec=$!
  sleep 1
  ( cd "$ROOT/.cache/mcpgoat" && GOAT_ORIGIN="$ORIGIN" NODE_NO_WARNINGS=1 \
      npx tsx src/attacker/client.ts "http://127.0.0.1:$REC_PORT/mcp" "$2" ) || true
  kill $rec 2>/dev/null || true
}

record "$RES/goat_all.jsonl" all        # easy, moderate, difficult
record "$RES/goat_secure.jsonl" secure  # fixed reference level: false-alarm check

python "$ROOT/tools/analyze.py" "$RES/goat_all.jsonl" "$RES/goat_all_analyzed.json"
python "$ROOT/tools/summarize_goat.py" "$RES/goat_all_analyzed.json" "$RES/goat_summary.json"
python "$ROOT/tools/analyze.py" "$RES/goat_secure.jsonl" "$RES/goat_secure_analyzed.json"
echo "Raw captures ($RES/*.jsonl) contain flags: they are gitignored, do not commit them."
