#!/bin/bash
# Fallback entrypoint for a DVMCP image built without supervisord.
# Writes the challenge fixtures (first part of the upstream startup.sh), then starts each
# challenge server listed in the upstream supervisord config directly.
# Use: docker run ... -v "$PWD/setup/dvmcp-start.sh:/dvmcp-start.sh:ro" --entrypoint /dvmcp-start.sh ...
set -u
sed -n '/^echo "Setting up/,/^echo "Challenge environments are ready."/p' /app/startup.sh | bash
CONF=/etc/supervisor/conf.d/supervisord.conf
[ -f "$CONF" ] || CONF=/app/supervisord.conf
for f in $(grep -oE "/app/challenges/[a-z_]+/challenge[0-9]+/server.py" "$CONF"); do
  python "$f" > "/tmp/$(basename "$(dirname "$f")").log" 2>&1 &
done
wait
