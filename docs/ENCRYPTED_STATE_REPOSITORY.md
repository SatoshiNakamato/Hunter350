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

## Coordinator documents and migration staging

The same canonical store also hosts encrypted compare-and-swap *documents* under `state/docs/<name>.json.enc` (bounded to 256 KiB of plaintext JSON; writes authenticate the stored revision, compare-and-swap against the expected blob SHA, and read back for equality). Two documents build on this:

- `remote-jobs` — the durable remote job coordinator queue (`hunter350/remote_job_coordinator.py`): typed, allow-listed job manifests (only the implemented `nuclei.scan` adapter validates; declared-but-unimplemented adapters fail closed), stored as content-addressed objects; single active lease with monotonically increasing fencing tokens; expired leases and missed dispatch deadlines are reclaimed with bounded attempts and retry backoff; result commits are idempotent under the fence; terminal history is bounded to the 100 most recent COMMITTED/FAILED_FINAL rows (`compact_queue`, run each worker cycle when enabled — active rows are never pruned, and pruned rows' objects become GC-eligible). The worker mirrors its existing remote Nuclei dispatch/poll/commit flow into this queue only when `HUNTER350_REMOTE_COORDINATOR_ENABLED=true` (default off); the mirror is fail-soft and never blocks the pre-existing flow. A dispatched remote Nuclei job whose cursor dispatch timestamp exceeds the 90-minute workflow timeout plus a 10-minute grace (6000s) is reclaimed and retried instead of blocking the worker forever.
- `migration-snapshot` — staged snapshots of local research state (`hunter350/research_state_migration.py`, CLI `--stage-state-snapshot`): research JSON and the SQLite knowledge database are copied consistently (SQLite backup API), chunked, encrypted, and uploaded as content-addressed objects; the manifest is committed by CAS and then parity-verified by read-back (digests, byte counts, SQLite integrity and per-table row counts). The worker also publishes periodic parity-verified encrypted snapshot backups of the knowledge SQLite from the save path on a coalesced cadence (`ResearchMemory._sync_knowledge_snapshot`, best-effort, never startup-gating) under the `knowledge-snapshot` manifest. This is snapshot backup, not row-level replication: direct `KnowledgeStore` mutations outside the save path do not trigger it, so snapshots can lag them; local SQLite stays authoritative and row-level remote replication remains incomplete (#266). Restore re-verifies parity first, refuses to overwrite existing destinations unless explicitly requested, and installs via temp-file + fsync + link. Staging never modifies the local source files, so rollback is simply "keep using local state"; local state stays authoritative and there is no automatic cutover. The combined staged size is capped at 32 MiB per source.

Key contract (single canonical design): all encrypted state-store data — snapshots, coordinator documents, and migration chunks — uses `HUNTER350_STATE_ENCRYPTION_KEY`. `HUNTER350_HEAVY_RESULT_KEY` remains scoped to the heavy-executor request/result handoff only and is never used for durable state storage; the PR #268 blueprint's second store (which used the heavy-result key for durable state) was not adopted.

## Retry, retention, and garbage collection

- Snapshot `save()` retries manifest CAS conflicts a bounded number of times (3) against a freshly authenticated manifest; authentication/integrity failures are never retried. Document writers (coordinator, migration) apply the same pattern at their layer.
- Interrupted uploads leave orphan content-addressed chunks, which are harmless but accumulate. `GitHubEncryptedStateStore.garbage_collect(referenced_ids, dry_run=True)` lists objects and reports unreferenced candidates without deleting; deletion requires explicit `dry_run=False`. `referenced_ids` may be a set or a zero-argument callable; a callable is evaluated only after the publication gate is held. Collection fails closed: any listing/validation error aborts before deletion, and a per-object CAS conflict keeps that object. Destructive collection is serialized against every reference-publishing writer through a single CAS-controlled **publication gate** (the encrypted `publication-gate` document): writers hold the gate across each document commit and snapshot-manifest advance, and GC holds it exclusively across reference resolution, listing, and deletion, renewing its lease and re-validating ownership before every delete. A read-then-publish pre-check would not be safe (a writer can pause between check and commit while GC acquires); holding the gate across the commit is. `put_object` stays outside the gate — an unreferenced upload creates no live reference, and blocked commits re-upload idempotently on retry. Expiry never transfers ownership: an expired gate blocks everyone until an operator runs `recover_expired_publication_gate()` after confirming the previous holder is inactive (recovery refuses while any gate is unexpired). Operationally, run destructive GC with the worker stopped; concurrent writers defer with `StateConflictError` and resume after release rather than corrupting state.
- `research_state_migration.collect_unreferenced_objects` gathers live references from all three document families — the current snapshot generation, every coordinator manifest/result object, and all retained migration history (rollback window) — and refuses to collect if any of them is unreadable or malformed.
- Migration manifests record per-source high-water marks (SHA-256, byte count; SQLite integrity + per-table row counts for the knowledge ledger). Parity verification recomputes against the high-water marks *and* the recorded digests, so an edited manifest or tampered chunk fails closed. Interruption at chunk-upload, manifest-commit, or restore-copy boundaries leaves the previous verified snapshot intact; re-staging is resumable and orphan chunks are GC-eligible.
