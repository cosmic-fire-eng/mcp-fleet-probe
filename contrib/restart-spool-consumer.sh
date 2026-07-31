#!/usr/bin/env bash
# Example host-side consumer for mcp-fleet-probe's restart-request spool.
#
# The probe container deliberately has NO Docker socket. When a server with a
# "containers" mapping crosses the DOWN threshold, the probe just writes
# <container>.req into the spool directory. THIS script — running on the host
# (cron every minute, or a systemd timer/path unit) as a user that can talk to
# Docker — decides whether to actually restart anything, applying its own
# allowlist and a per-container rate limit. That separation means a
# compromised or misbehaving probe can at worst request restarts of
# containers you explicitly allowlisted, at a bounded rate.
#
# Adapt ALLOWLIST (and MIN_INTERVAL_S) to your fleet before use.
#
# Example crontab entry:
#   * * * * * /opt/mcp-fleet-probe/contrib/restart-spool-consumer.sh >> /var/log/mcp-restart.log 2>&1
set -euo pipefail

SPOOL="${SPOOL:-/run/mcp-fleet-probe-restart}"
STATE_DIR="${STATE_DIR:-/var/tmp/mcp-fleet-probe-restart-state}"
MIN_INTERVAL_S="${MIN_INTERVAL_S:-600}"   # at most one restart per container per 10 min

# Containers this host is willing to restart on the probe's request.
ALLOWLIST=(
  "weather-mcp"
  "tickets-mcp"
)

[ -d "$SPOOL" ] || exit 0
mkdir -p "$STATE_DIR"

shopt -s nullglob
for req in "$SPOOL"/*.req; do
  container="$(basename "$req" .req)"
  rm -f "$req"   # consume the request whatever happens next

  allowed=0
  for a in "${ALLOWLIST[@]}"; do
    [ "$a" = "$container" ] && allowed=1
  done
  if [ "$allowed" -ne 1 ]; then
    echo "$(date -Is) SKIP not allowlisted: $container" >&2
    continue
  fi

  stamp="$STATE_DIR/$container.last"
  now=$(date +%s)
  if [ -f "$stamp" ] && [ $((now - $(cat "$stamp"))) -lt "$MIN_INTERVAL_S" ]; then
    echo "$(date -Is) SKIP rate-limited: $container" >&2
    continue
  fi

  echo "$now" > "$stamp"
  echo "$(date -Is) RESTART $container"
  docker restart "$container"
done
