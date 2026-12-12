#!/bin/sh
set -eu

# Northflank mounts the persistent volume over /data. Normalize ownership on
# every start so existing root-owned state from older images remains readable.
if [ ! -d /data ]; then
    mkdir -p /data
fi
chown -R hunter350:hunter350 /data
chmod 0700 /data
umask 077

# No application code or browser process runs as root.
exec gosu hunter350 "$@"
