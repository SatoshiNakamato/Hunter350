#!/bin/sh
set -eu

# Northflank may mount /data with root ownership. Repair ownership once per
# volume: after the root directory belongs to the worker, later restarts avoid
# recursively walking an ever-growing research database and evidence volume.
mkdir -p /data
if [ ! -f /data/custom_payloads.json ]; then
    cp /app/resources/payloads/custom_payloads.json /data/custom_payloads.json
fi
if [ "$(stat -c '%u:%g' /data)" != "10001:10001" ]; then
    chown -R --no-dereference 10001:10001 /data
fi
chmod 0700 /data
exec gosu 10001:10001 "$@"
