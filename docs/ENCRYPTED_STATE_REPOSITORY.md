# Encrypted GitHub state adapter (staged; not enabled)

This change adds an opt-in adapter and synthetic tests only. It does not
change worker persistence paths, upload `/data`, or perform a Northflank cutover.

## Configuration for a future migration rehearsal

- `HUNTER350_STATE_REPOSITORY=SatoshiNakamato/Hunter350-state`
- `HUNTER350_STATE_GITHUB_TOKEN`: fine-grained token restricted to the private
  state repository with **Contents: read and write** only.
- `HUNTER350_STATE_ENCRYPTION_KEY`: a dedicated Fernet key, distinct from the
  account-vault key, stored only as a runtime secret.
- Branch defaults to `main`.

The adapter encrypts bytes before sending requests and currently caps each snapshot at 700 KiB because it uses GitHub's Contents API for reads. Larger runtime state needs a chunked Git-object implementation before it can be migrated. Immutable ciphertext objects
are stored under `state/objects/`; a versioned manifest points to the latest
object. Manifest updates use the prior blob SHA and fail closed on conflicts.
An unreferenced ciphertext object after a failed manifest update is harmless.

## Mandatory safety limits

- Create consistent SQLite snapshots with SQLite's backup API; never upload a
  live database file directly.
- Never include credentials, tokens, keys, cookies, SMTP material, or plaintext
  logs in a snapshot.
- Back up the encryption key separately. Losing it makes snapshots unrecoverable.
- Git history retains old encrypted blobs; deleting paths does not erase history.
- This adapter is not integrated with ResearchMemory, knowledge SQLite, AI
  provider state, account vault, or email outbox. Do not configure it in
  Northflank or treat it as a source of truth.
- Before production cutover, add restore drills, concurrency tests, retention
  policy, GitHub object-size validation, and a synthetic migration rehearsal.
