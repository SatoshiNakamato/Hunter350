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
NUCLEI_CONFIG_DIR=/data/.config
NUCLEI_CACHE_DIR=/data/.cache
# Nuclei's validation marker cache is rooted at $HOME/.hunter350; keep HOME
# on the writable persistent volume rather than the nonexistent passwd home.
export HOME=/data
export HUNTER350_NUCLEI_STATE_DIR="$NUCLEI_STATE_DIR"
export XDG_CONFIG_HOME="$NUCLEI_CONFIG_DIR"
export XDG_CACHE_HOME="$NUCLEI_CACHE_DIR"
mkdir -p "$NUCLEI_STATE_DIR" "$NUCLEI_VALIDATION_DIR" "$NUCLEI_CONFIG_DIR/nuclei" "$NUCLEI_CONFIG_DIR/uncover" "$NUCLEI_CACHE_DIR" /data/nuclei-templates
chown -R 10001:10001 "$NUCLEI_CONFIG_DIR" "$NUCLEI_CACHE_DIR"
chmod 0700 "$NUCLEI_CONFIG_DIR" "$NUCLEI_CACHE_DIR"
chown 10001:10001 /data/.hunter350
# Repair ownership of runtime state FILES as well: a root-owned template-update
# marker is unreadable/unreplaceable by the worker and silently disables the
# 24-hour update throttle, re-downloading every template each cycle.
if [ -f /data/.hunter350/nuclei-template-update.json ]; then
    chown 10001:10001 /data/.hunter350/nuclei-template-update.json
fi
chown -R 10001:10001 "$NUCLEI_STATE_DIR" "$NUCLEI_VALIDATION_DIR"
chmod 0700 /data/.hunter350 "$NUCLEI_STATE_DIR" "$NUCLEI_VALIDATION_DIR"

# The mount root itself must remain traversable by the worker even when an
# older volume already contains the ownership marker but was remounted root-owned.
chown 10001:10001 /data
chmod 0700 /data

# Keep vault ciphertext, recovery markers, locks and archived ciphertext private
# after persistent-volume ownership repair/remounts, before dropping privileges.
VAULT_PATH="${HUNTER350_ACCOUNT_VAULT_PATH:-/data/account_vault.bin}"
if [ -f "$VAULT_PATH" ] && [ ! -L "$VAULT_PATH" ]; then
    chown 10001:10001 "$VAULT_PATH"
    chmod 0600 "$VAULT_PATH"
fi
for private_file in "${VAULT_PATH}.recovery-"*; do
    if [ -f "$private_file" ] && [ ! -L "$private_file" ]; then
        chown 10001:10001 "$private_file"
        chmod 0600 "$private_file"
    fi
done

# Check access as the actual worker UID; a root-side -w check can succeed even
# when the unprivileged process cannot create its resumable state directories.
if ! gosu 10001:10001 test -w "$NUCLEI_STATE_DIR" \
        || ! gosu 10001:10001 test -w "$NUCLEI_VALIDATION_DIR" \
        || ! gosu 10001:10001 test -w "$NUCLEI_CONFIG_DIR" \
        || ! gosu 10001:10001 test -w "$NUCLEI_CACHE_DIR" \
        || ! gosu 10001:10001 sh -c 'probe=$(mktemp "$1/.hunter350-write-test.XXXXXX") && rm -f "$probe"' sh "$NUCLEI_STATE_DIR" \
        || ! gosu 10001:10001 sh -c 'probe=$(mktemp "$1/.hunter350-write-test.XXXXXX") && rm -f "$probe"' sh "$NUCLEI_VALIDATION_DIR" \
        || ! gosu 10001:10001 sh -c 'probe=$(mktemp "$1/.hunter350-write-test.XXXXXX") && rm -f "$probe"' sh "$NUCLEI_CONFIG_DIR" \
        || ! gosu 10001:10001 sh -c 'probe=$(mktemp "$1/.hunter350-write-test.XXXXXX") && rm -f "$probe"' sh "$NUCLEI_CACHE_DIR"; then
    echo "FATAL: Nuclei runtime state directories failed the UID 10001 create/write/delete probe." >&2
    exit 1
fi
echo "Nuclei runtime storage: state_create_write_delete=yes; validation_create_write_delete=yes; config_create_write_delete=yes; config_root=$NUCLEI_CONFIG_DIR; state_root=$HUNTER350_NUCLEI_STATE_DIR; data_root_owner=10001"

exec gosu 10001:10001 "$@"
