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

# Runtime state is deliberately repaired on EVERY start. A previous image may
# have created state-key directories as root before the worker was dropped to
# UID 10001. A one-time marker cannot detect those stale per-key directories.
# Limit recursive ownership repair to the small runtime state trees; do not walk
# the much larger Nuclei template cache on every restart.
NUCLEI_STATE_DIR=/data/.hunter350/nuclei-state
NUCLEI_VALIDATION_DIR=/data/.hunter350/nuclei-template-validation
mkdir -p "$NUCLEI_STATE_DIR" "$NUCLEI_VALIDATION_DIR" /data/nuclei-templates
chown -R 10001:10001 /data/.hunter350
chmod 0700 /data/.hunter350 "$NUCLEI_STATE_DIR" "$NUCLEI_VALIDATION_DIR"

# The mount root itself must remain traversable by the worker even when an
# older volume already contains the ownership marker but was remounted root-owned.
chown 10001:10001 /data
chmod 0700 /data

# Check access as the actual worker UID; a root-side -w check can succeed even
# when the unprivileged process cannot create its resumable state directories.
if ! gosu 10001:10001 sh -c '
    set -eu
    root="$1"
    probe=$(mktemp -d "$root/.startup-probe.XXXXXX")
    mkdir "$probe"
    printf "hunter350-write-probe\\n" > "$probe/write-test"
    mv "$probe/write-test" "$probe/renamed-test"
    test -s "$probe/renamed-test"
    rm "$probe/renamed-test"
    rmdir "$probe"
' sh "$NUCLEI_STATE_DIR"; then
    echo "FATAL: Nuclei state directory cannot create, write, rename, and remove files as UID 10001." >&2
    exit 1
fi
if ! gosu 10001:10001 sh -c '
    set -eu
    root="$1"
    probe=$(mktemp -d "$root/.startup-probe.XXXXXX")
    mkdir "$probe"
    rmdir "$probe"
' sh "$NUCLEI_VALIDATION_DIR"; then
    echo "FATAL: Nuclei validation directory cannot create directories as UID 10001." >&2
    exit 1
fi
echo "Nuclei runtime storage: state_create_write_rename=yes; validation_create=yes; data_root_owner=10001"

exec gosu 10001:10001 "$@"
