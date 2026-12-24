#!/bin/sh
set -eu

# Northflank may mount /data with root ownership. Seed the researcher-editable
# payload file before handing the volume to the unprivileged worker.
mkdir -p /data
if [ ! -e /data/custom_payloads.json ] && [ ! -L /data/custom_payloads.json ]; then
    cp /app/resources/payloads/custom_payloads.json /data/custom_payloads.json
fi
if [ -f /data/custom_payloads.json ] && [ ! -L /data/custom_payloads.json ]; then
    chown 10001:10001 /data/custom_payloads.json
    chmod 0640 /data/custom_payloads.json
fi

# Fix ownership once per persistent volume without dereferencing symlinks.
OWNERSHIP_MARKER=/data/.hunter350-ownership-v1
if [ ! -f "$OWNERSHIP_MARKER" ] && [ ! -L "$OWNERSHIP_MARKER" ]; then
    chown -hR 10001:10001 /data
    : > "$OWNERSHIP_MARKER"
    chown 10001:10001 "$OWNERSHIP_MARKER"
    chmod 0600 "$OWNERSHIP_MARKER"
fi

# Keep shared runtime locations writable for the browser and upstream tools.
RUNTIME_CONFIG_DIR=/data/.config
RUNTIME_CACHE_DIR=/data/.cache
export HOME=/data
export XDG_CONFIG_HOME="$RUNTIME_CONFIG_DIR"
export XDG_CACHE_HOME="$RUNTIME_CACHE_DIR"
mkdir -p /data/.hunter350 "$RUNTIME_CONFIG_DIR" "$RUNTIME_CACHE_DIR"
for runtime_dir in /data/.hunter350 "$RUNTIME_CONFIG_DIR" "$RUNTIME_CACHE_DIR"; do
    if [ -d "$runtime_dir" ] && [ ! -L "$runtime_dir" ]; then
        chown -hR 10001:10001 "$runtime_dir"
        chmod 0700 "$runtime_dir"
    fi
done

if [ -d /data ] && [ ! -L /data ]; then
    chown 10001:10001 /data
    chmod 0700 /data
fi

# Keep vault ciphertext, recovery markers, locks and archived ciphertext private
# after persistent-volume ownership repair/remounts, before dropping privileges.
VAULT_PATH="${HUNTER350_ACCOUNT_VAULT_PATH:-/data/account_vault.bin}"
if [ -f "$VAULT_PATH" ] && [ ! -L "$VAULT_PATH" ]; then
    chown 10001:10001 "$VAULT_PATH"
    chmod 0600 "$VAULT_PATH"
fi
for private_file in "${VAULT_PATH}.recovery-"* "${VAULT_PATH}.recovery.lock"; do
    if [ -f "$private_file" ] && [ ! -L "$private_file" ]; then
        chown 10001:10001 "$private_file"
        chmod 0600 "$private_file"
    fi
done

# Probe shared runtime directories as the actual worker UID. A root-side -w
# check can succeed even when the unprivileged process cannot write.
if ! gosu 10001:10001 test -w "$RUNTIME_CONFIG_DIR" \
        || ! gosu 10001:10001 test -w "$RUNTIME_CACHE_DIR" \
        || ! gosu 10001:10001 sh -c 'probe=$(mktemp "$1/.hunter350-write-test.XXXXXX") && rm -f "$probe"' sh "$RUNTIME_CONFIG_DIR" \
        || ! gosu 10001:10001 sh -c 'probe=$(mktemp "$1/.hunter350-write-test.XXXXXX") && rm -f "$probe"' sh "$RUNTIME_CACHE_DIR"; then
    echo "FATAL: shared runtime directories failed the UID 10001 create/write/delete probe." >&2
    exit 1
fi
echo "Runtime storage: config_create_write_delete=yes; cache_create_write_delete=yes; nuclei=DISABLED; data_root_owner=10001"

exec gosu 10001:10001 "$@"
