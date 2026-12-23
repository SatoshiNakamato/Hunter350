#!/bin/sh
# Minimal liveness probe for the worker; do not start a second Python process.
set -eu

state_path=\${HUNTER350_RESEARCH_STATE:-/data/research.json}
data_root=$(dirname "$state_path")
heartbeat=\${HUNTER350_WORKER_HEARTBEAT:-\${data_root}/worker.heartbeat}
max_age=\${HUNTER350_HEALTH_MAX_AGE_SECONDS:-180}

case "$max_age" in
    ''|*[!0-9]*) max_age=180 ;;
esac
[ "$max_age" -ge 120 ] || max_age=120
[ "$max_age" -le 3600 ] || max_age=3600

[ -d "$data_root" ] && [ -f "$heartbeat" ] || exit 1
# Test actual write access as the unprivileged worker UID, not root.
probe=$(gosu 10001:10001 sh -c 'umask 077; mktemp "$1/.healthcheck.XXXXXX"' sh "$data_root") || exit 1
[ -f "$probe" ] || exit 1
gosu 10001:10001 rm -f "$probe" || exit 1
if [ "$data_root" = "/data" ]; then
    awk '$2 == "/data" { found=1 } END { exit !found }' /proc/mounts || exit 1
fi

now=$(date +%s)
modified=$(stat -c %Y "$heartbeat")
age=$((now - modified))
if [ "$age" -ge 0 ] && [ "$age" -le "$max_age" ]; then
    exit 0
fi

# A stale progress heartbeat is healthy only during an explicitly recorded
# scheduler wait and while the worker process is still alive. A hung research
# stage leaves RUNNING in the status file and fails this probe.
status_file=${HUNTER350_WORKER_STATUS:-$(dirname "$heartbeat")/worker.status}
if [ -f "$status_file" ] && kill -0 1 2>/dev/null; then
    idle_until=$(sed -n 's/^IDLE_UNTIL=//p' "$status_file" | head -n 1)
    case "$idle_until" in
        ''|*[!0-9]*) exit 1 ;;
    esac
    idle_grace=$((idle_until + max_age))
    [ "$now" -le "$idle_grace" ]
    exit $?
fi
exit 1
