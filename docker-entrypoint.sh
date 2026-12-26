#!/bin/sh
set -eu

# Northflank may mount /data with root ownership. Never follow a volume symlink.
if [ -L /data ]; then
    echo "FATAL: /data must be a real mounted directory, not a symlink." >&2
    exit 1
fi
mkdir -p /data
VAULT_PATH="${HUNTER350_ACCOUNT_VAULT_PATH:-/data/account_vault.bin}"
VAULT_NAME=$(basename "$VAULT_PATH")
if [ -z "$VAULT_NAME" ] || [ "$VAULT_NAME" = "." ] || [ "$VAULT_NAME" = ".." ]; then
    echo "FATAL: account vault path must identify a file under /data." >&2
    exit 1
fi
VAULT_PARENT_REAL=$(readlink -f "$(dirname "$VAULT_PATH")")
case "$VAULT_PARENT_REAL" in
    /data|/data/*) ;;
    *) echo "FATAL: account vault path must resolve inside /data." >&2; exit 1 ;;
esac

# Reject hardlinks before any ownership or mode changes can affect paths outside /data.
HARDLINK_PATH=$(find /data -xdev \( -type f -o -type l \) -links +1 -print -quit)
if [ -n "$HARDLINK_PATH" ]; then
    echo "FATAL: persistent data contains hardlinked files; refusing recursive ownership repair." >&2
    exit 1
fi
if [ -L /data/custom_payloads.json ]; then
    echo "FATAL: custom_payloads.json must not be a symlink." >&2
    exit 1
fi
if [ ! -e /data/custom_payloads.json ]; then
    cp /app/resources/payloads/custom_payloads.json /data/custom_payloads.json
fi
if [ -f /data/custom_payloads.json ]; then
    chown -h 10001:10001 /data/custom_payloads.json
    chmod 0640 /data/custom_payloads.json
fi
# Fix ownership on first start or when a remounted volume has reverted to root.
OWNERSHIP_MARKER=/data/.hunter350-ownership-v1
if [ -L "$OWNERSHIP_MARKER" ]; then
    echo "FATAL: ownership marker must not be a symlink." >&2
    exit 1
fi
MARKER_OWNER=missing
if [ -f "$OWNERSHIP_MARKER" ]; then
    MARKER_OWNER=$(stat -c %u "$OWNERSHIP_MARKER")
fi
DATA_OWNER=$(stat -c %u /data)
if [ ! -f "$OWNERSHIP_MARKER" ] || [ "$MARKER_OWNER" != "10001" ] || [ "$DATA_OWNER" != "10001" ]; then
    chown -hR 10001:10001 /data
    : > "$OWNERSHIP_MARKER"
    chown -h 10001:10001 "$OWNERSHIP_MARKER"
    chmod 0600 "$OWNERSHIP_MARKER"
fi
# Keep shared runtime locations writable without following symlinked directories.
RUNTIME_CONFIG_DIR=/data/.config
RUNTIME_CACHE_DIR=/data/.cache
export HOME=/data
export XDG_CONFIG_HOME="$RUNTIME_CONFIG_DIR"
export XDG_CACHE_HOME="$RUNTIME_CACHE_DIR"
for runtime_dir in /data/.hunter350 "$RUNTIME_CONFIG_DIR" "$RUNTIME_CACHE_DIR"; do
    if [ -L "$runtime_dir" ]; then
        echo "FATAL: runtime directory $runtime_dir must not be a symlink." >&2
        exit 1
    fi
    mkdir -p "$runtime_dir"
    chown -hR 10001:10001 "$runtime_dir"
    chmod 0700 "$runtime_dir"
done

# Keep the mount root traversable by the worker.
chown -h 10001:10001 /data
chmod 0700 /data
for worker_file in /data/worker.heartbeat /data/worker.lock; do
    if [ -L "$worker_file" ]; then
        echo "FATAL: worker runtime files must not be symlinks." >&2
        exit 1
    fi
    if [ -e "$worker_file" ] && [ ! -f "$worker_file" ]; then
        echo "FATAL: worker runtime files must be regular files." >&2
        exit 1
    fi
    if [ -f "$worker_file" ]; then
        chown -h 10001:10001 "$worker_file"
        if [ "$worker_file" = "/data/worker.lock" ]; then
            chmod 0600 "$worker_file"
        else
            chmod 0640 "$worker_file"
        fi
    fi
done
# Keep vault ciphertext, recovery markers, locks and archived ciphertext private
# after persistent-volume ownership repair/remounts, before dropping privileges.
if [ -L "$VAULT_PATH" ]; then
    echo "FATAL: account vault must not be a symlink." >&2
    exit 1
fi
if [ -f "$VAULT_PATH" ]; then
    chown -h 10001:10001 "$VAULT_PATH"
    chmod 0600 "$VAULT_PATH"
fi
for private_file in "${VAULT_PATH}.recovery-"* "${VAULT_PATH}.recovery.lock" "${VAULT_PATH}.lock"; do
    if [ -L "$private_file" ]; then
        echo "FATAL: vault recovery/lock files must not be symlinks." >&2
        exit 1
    fi
    if [ -f "$private_file" ]; then
        chown -h 10001:10001 "$private_file"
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
NUCLEI_CONFIGURED=$(printf "%s" "${HUNTER350_NUCLEI_ENABLED:-false}" | tr "[:upper:]" "[:lower:]")
case "$NUCLEI_CONFIGURED" in
    1|true|yes|on) NUCLEI_CONFIGURED=ENABLED ;;
    0|false|no|off) NUCLEI_CONFIGURED=DISABLED ;;
    *) NUCLEI_CONFIGURED=INVALID ;;
esac
echo "Runtime storage: config_create_write_delete=yes; cache_create_write_delete=yes; nuclei_configured=$NUCLEI_CONFIGURED; data_root_owner=10001"

exec gosu 10001:10001 "$@"
