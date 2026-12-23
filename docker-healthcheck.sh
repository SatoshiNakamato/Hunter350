#!/bin/sh
# Minimal liveness probe for the 512 MB worker. Avoid starting a second Python
# interpreter while the research process is under cgroup memory pressure.
set -eu

state_path=${HUNTER350_RESEARCH_STATE:-/data/research.json}
data_root=$(dirname "$state_path")
heartbeat=${HUNTER350_WORKER_HEARTBEAT:-${data_root}/worker.heartbeat}
max_age=${HUNTER350_HEALTH_MAX_AGE_SECONDS:-180}

case "$max_age" in
    ''|*[!0-9]*) max_age=180 ;;
esac
[ "$max_age" -ge 120 ] || max_age=120
[ "$max_age" -le 3600 ] || max_age=3600

[ -d "$data_root" ] && [ -f "$heartbeat" ] || exit 1
if [ "$data_root" = "/data" ]; then
    awk -v mount="$data_root" '$2 == mount { found=1 } END { exit !found }' /proc/mounts
fi
if [ "$(id -u)" = "0" ] && command -v gosu >/dev/null 2>&1; then
    gosu 10001 sh -c 'probe="$1/.healthcheck-write-$"; : > "$probe" && rm -f "$probe"' sh "$data_root"
else
    probe="$data_root/.healthcheck-write-$"
    : > "$probe" && rm -f "$probe"
fi

now=$(date +%s)
modified=$(stat -c %Y "$heartbeat")
age=$((now - modified))
[ "$age" -ge 0 ] && [ "$age" -le "$max_age" ]
