#!/bin/sh
# Minimal liveness probe for the 512 MB worker. Avoid starting a second Python
# interpreter while the research process is under cgroup memory pressure.
set -eu

data_root=/data
heartbeat=${HUNTER350_WORKER_HEARTBEAT:-${data_root}/worker.heartbeat}
max_age=${HUNTER350_HEALTH_MAX_AGE_SECONDS:-180}

case "$max_age" in
    ''|*[!0-9]*) max_age=180 ;;
esac
[ "$max_age" -ge 120 ] || max_age=120
[ "$max_age" -le 3600 ] || max_age=3600

[ -d "$data_root" ] && [ -w "$data_root" ] && [ -f "$heartbeat" ] || exit 1
awk -v mount="$data_root" '$2 == mount { found=1 } END { exit !found }' /proc/mounts

now=$(date +%s)
modified=$(stat -c %Y "$heartbeat")
age=$((now - modified))
[ "$age" -ge 0 ] && [ "$age" -le "$max_age" ]
