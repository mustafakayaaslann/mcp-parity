#!/usr/bin/env bash
# Clone the upstream labs (and optionally the comparison tool) at the pinned commits into .cache/.
# Nothing here is vendored: the labs stay upstream under their own licenses.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
CACHE="$ROOT/.cache"
# shellcheck source=/dev/null
source "$HERE/labs.lock"
mkdir -p "$CACHE"

fetch() {  # name repo commit
  local dir="$CACHE/$1"
  if [ ! -d "$dir/.git" ]; then git clone --quiet "$2" "$dir"; fi
  git -C "$dir" fetch --quiet origin
  git -C "$dir" checkout --quiet "$3"
  echo "$1 at $(git -C "$dir" rev-parse --short HEAD)"
}

fetch dvmcp "$DVMCP_REPO" "$DVMCP_COMMIT"
fetch mcpgoat "$MCPGOAT_REPO" "$MCPGOAT_COMMIT"
# One-line change to the upstream attack client: let GOAT_ORIGIN point at the real server
# when the client talks to it through recorder.py on another port.
git -C "$CACHE/mcpgoat" apply --check "$ROOT/patches/mcpgoat_client_origin.diff" 2>/dev/null \
  && git -C "$CACHE/mcpgoat" apply "$ROOT/patches/mcpgoat_client_origin.diff" \
  || echo "mcpgoat client patch already applied or not needed"

if [ "${WITH_RIVAL:-0}" = "1" ]; then
  fetch mcp-context-protector "$RIVAL_REPO" "$RIVAL_COMMIT"
  echo "Optional: git -C \"$CACHE/mcp-context-protector\" apply \"$ROOT/patches/local_compat_fix.diff\" if --url mode hangs (see README)."
fi
