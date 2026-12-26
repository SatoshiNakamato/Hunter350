# Encrypted GitHub research-memory backup

The worker integrates `ResearchMemory` with the private state repository as an encrypted, versioned backup. Northflank `/data/research.json` remains the live source of truth. The worker backs up the existing local snapshot on startup and after subsequent local saves. A remote backup failure never rolls back or blocks a successful local save.

## Runtime configuration

- `HUNTER350_STATE_REPOSITORY=SatoshiNakamato/Hunter350-state`
- `HUNTER350_STATE_GITHUB_TOKEN`: fine-grained token restricted to the private state repository with **Contents: read and write** only.
- `HUNTER350_STATE_ENCRYPTION_KEY`: dedicated Fernet key, distinct from the account-vault key, stored only as a runtime secret.
- `HUNTER350_STATE_SYNC_ENABLED=false`: optional explicit kill switch. Sync is enabled when the three required settings are present.
- `HUNTER350_STATE_SYNC_INTERVAL_SECONDS`: optional backup interval, clamped to 60–3600 seconds (default 900).

The adapter verifies the destination repository metadata and requires the exact configured repository to be private. Payloads are compressed, split into at most 512 KiB chunks, encrypted before upload, and stored as immutable plaintext-content-addressed objects. A small encrypted manifest references the chunks. Each chunk is read back and authenticated; the manifest uses the prior Git blob SHA to reject stale updates. Identical chunk writes are idempotent.

## Restore and failure behavior

- On startup, remote restore is attempted **only if both** the local primary snapshot and its `.bak` are absent.
- Restore is written to a temporary file, fsynced, and linked into place without replacing a concurrently-created local file.
- If local state is absent but a configured remote restore fails, startup fails closed rather than silently creating an empty memory and overwriting the only backup.
- If local state exists, it remains authoritative. Remote backup errors are logged and deferred; local persistence succeeds independently.
- The remote snapshot is capped at the same 8 MiB written-state ceiling as `ResearchMemory`. Decompression is bounded and validates chunk IDs, lengths, hashes, zlib completion, and trailing data.

## Scope and security boundary

This integration backs up **only** the privacy-minimal `research.json` memory snapshot. It does not migrate the SQLite knowledge database, event spool, account vault, SMTP outbox, browser profiles, provider state, or temporary work files. Those remain on Northflank `/data` and require separate migration designs if ever requested.

Never upload credentials, tokens, encryption keys, cookies, SMTP material, plaintext logs, or private PoC evidence. The encryption key must be backed up separately and securely; losing it makes remote snapshots unrecoverable. Git history retains old encrypted objects even after paths are deleted.

This is encrypted backup/restore integration, not a switch to GitHub as the live writable database. Northflank remains authoritative; no local file is deleted or replaced by a remote snapshot when local state exists.
