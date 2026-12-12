#!/usr/bin/env bash
# Build a lab from its upstream Dockerfile and run it bound to 127.0.0.1 only.
#   setup/run_lab.sh dvmcp
#   setup/run_lab.sh mcpgoat [easy|moderate|difficult|secure]
#   setup/run_lab.sh stop
# These servers are deliberately vulnerable. Never publish their ports beyond loopback.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="$ROOT/.cache"

case "${1:-}" in
  dvmcp)
    docker build -q -t parity-lab-dvmcp "$CACHE/dvmcp"
    docker rm -f parity-lab-dvmcp >/dev/null 2>&1 || true
    # DVMCP_ROLE=player: the 15 challenge servers only, no dashboard.
    docker run -d --name parity-lab-dvmcp -e DVMCP_ROLE=player \
      -p 127.0.0.1:9001-9015:9001-9015 parity-lab-dvmcp
    echo "DVMCP challenges on http://127.0.0.1:9001/mcp ... :9015/mcp"
    ;;
  mcpgoat)
    level="${2:-easy}"
    docker build -q -t parity-lab-mcpgoat "$CACHE/mcpgoat"
    docker rm -f parity-lab-mcpgoat >/dev/null 2>&1 || true
    docker run -d --name parity-lab-mcpgoat -e MCPGOAT_LEVEL="$level" \
      -p 127.0.0.1:7332:7332 parity-lab-mcpgoat
    echo "MCPGoat ($level) on http://127.0.0.1:7332/mcp"
    ;;
  stop)
    docker rm -f parity-lab-dvmcp parity-lab-mcpgoat >/dev/null 2>&1 || true
    echo "stopped"
    ;;
  *)
    echo "usage: $0 dvmcp | mcpgoat [level] | stop" >&2; exit 2 ;;
esac
