#!/bin/sh
set -eu

# Northflank may mount /data with root ownership. Seed the researcher-editable
# payload file before handing the volume to the unprivileged worker.
mkdir -p /data
if [ ! -f /data/custom_payloads.json ]; then
    cp /app/resources/payloads/custom_payloads.json /data/custom_payloads.json
fi

# Fix ownership once per persistent volume. Recursively walking the full Nuclei
# template cache on every container restart can add minutes to startup time.
# The marker is written only after the initial ownership repair succeeds.
OWNERSHIP_MARKER=/data/.hunter350-ownership-v1
if [ ! -f "$OWNERSHIP_MARKER" ]; then
    chown -R 10001:10001 /data
    : > "$OWNERSHIP_MARKER"
    chown 10001:10001 "$OWNERSHIP_MARKER"
    chmod 0600 "$OWNERSHIP_MARKER"
fi
# Nuclei stores resumable batch state and its template cache under HOME=/data.
# Repair these specific trees once without recursively chowning the entire volume
# on every restart. This also repairs stale root-owned files left by older images.
NUCLEI_RUNTIME_MARKER=/data/.hunter350-nuclei-runtime-permissions-v1
if [ ! -f "$NUCLEI_RUNTIME_MARKER" ]; then
    mkdir -p /data/.hunter350/nuclei-state /data/nuclei-templates
    chown -R 10001:10001 /data/.hunter350 /data/nuclei-templates
    : > "$NUCLEI_RUNTIME_MARKER"
    chown 10001:10001 "$NUCLEI_RUNTIME_MARKER"
    chmod 0600 "$NUCLEI_RUNTIME_MARKER"
fi

chmod 0700 /data
exec gosu 10001:10001 "$@"
