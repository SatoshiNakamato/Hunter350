#!/bin/sh
set -eu

# Northflank may mount /data with root ownership. Fix only the dedicated state
# volume, then drop privileges before Python or Chromium starts.
mkdir -p /data
if [ ! -f /data/custom_payloads.json ]; then
    cp /app/resources/payloads/custom_payloads.json /data/custom_payloads.json
fi
chown -R 10001:10001 /data
chmod 0700 /data
exec gosu 10001:10001 "$@"
