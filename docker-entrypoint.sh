#!/bin/sh
set -eu

# Northflank may mount /data with root ownership. Repair ownership once per
# volume: after the root directory belongs to the worker, later restarts avoid
# recursively walking an ever-growing research database and evidence volume.
mkdir -p /data
if [ -L /data/custom_payloads.json ]; then
    echo "Refusing symlinked custom payload configuration." >&2
    exit 1
fi
if [ -e /data/custom_payloads.json ] && [ ! -f /data/custom_payloads.json ]; then
    echo "Custom payload configuration must be a regular file." >&2
    exit 1
fi
if [ ! -e /data/custom_payloads.json ]; then
    temp_file="$(mktemp /data/.custom_payloads.XXXXXX)"
    cp /app/resources/payloads/custom_payloads.json "$temp_file"
    chmod 0600 "$temp_file"
    chown 10001:10001 "$temp_file"
    mv "$temp_file" /data/custom_payloads.json
fi
if [ "$(stat -c '%u:%g' /data)" != "10001:10001" ]; then
    chown -R --no-dereference 10001:10001 /data
fi
chmod 0700 /data
exec gosu 10001:10001 "$@"
