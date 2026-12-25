# Hunter350 GitHub worker and storage architecture

**Status:** implementation blueprint; not a claim that the migration is complete.
**Primary constraint:** Northflank runs continuously on 0.2 vCPU / 512 MiB. It is the coordinator, not the compute plane.
**Operating rule:** authorized bug-bounty research only. Re-check the current program policy and exact in-scope asset before every worker action. Never bypass a denial or a published restriction. HackerOne submissions remain manual; deliver candidate PoCs to the operator by email for review.

## 1. Target topology

```text
                    NORTHFLANK (always-on, 512 MiB)
  +--------------------------------------------------------------+
  | Hotd0g coordinator                                           |
  | - discover programs / refresh policy and scope               |
  | - fair queue, leases, retry schedule, deduplication          |
  | - create small typed job manifests                            |
  | - dispatch / poll GitHub Actions                              |
  | - verify compact result envelope and advance cursors          |
  | - heartbeat, SMTP handoff, compact operational status         |
  |                                                              |
  | Local durable state: small index + last-known checkpoints     |
  +------------------------------+-------------------------------+
                                 |
                    HTTPS GitHub API (small payloads)
                                 |
          +----------------------+----------------------+
          |                                             |
          v                                             v
  PRIVATE GITHUB STATE STORE                     GITHUB ACTIONS
  - encrypted immutable job records              - one heavy job at a time
  - encrypted snapshots / checkpoints             - hosted runner per job
  - manifest + compare-and-swap head               - typed adapter only
  - content hash / schema / sequence               - fresh policy + scope check
  - dedupe and recovery index                      - bounded output / timeout
          ^                                             |
          |                                             v
          +----------- encrypted result package --------+
                    (temporary artifact transport)
```

### Responsibility boundary

**Northflank keeps only continuous, low-memory work:**
- program discovery and policy/scope refresh;
- queue selection, fairness, lease renewal and retry timing;
- compact job manifests and opaque job identifiers;
- GitHub dispatch and status polling;
- small verified result summaries and cursor advancement;
- heartbeat, notification email and operator-facing health logs.

**GitHub Actions owns resource-intensive work:**
- Nuclei (already offloaded by the existing heavy-Nuclei executor);
- Amass, Katana, httpx, Subfinder and tlsx when the measured job profile exceeds the Northflank budget;
- headless browser/crawl workloads;
- large fixture suites, chain revalidation and other validation batches when profiling shows they exceed the budget;
- CPU/RAM-intensive parsing, correlation or analysis over bounded job inputs.

Do not offload every function just because it exists. Each adapter gets a declared resource class and a measured memory/time envelope. Small single-request posture checks and queue coordination remain local unless measurements show otherwise.

## 2. Typed job protocol

All work crosses the boundary as a versioned, typed manifest. No arbitrary shell command, Python expression, workflow name, or caller-supplied executable is accepted.

Required manifest fields:
- `schema_version`, `job_id`, `idempotency_key`, `adapter`, `adapter_version`;
- `program_handle`, `policy_revision` / digest, `scope_digest`, and exact scope references;
- bounded target/input references (not unbounded inline inventories);
- resource class, timeout, output cap, attempt number and creation time;
- opaque storage object references and expected content hashes.

Adapter allow-list (initial):
- `nuclei.scan`
- `recon.subfinder_passive`
- `recon.amass_passive`
- `recon.katana_scoped`
- `recon.httpx_scoped`
- `recon.tlsx_scoped`
- `browser.recon_scoped`
- `validation.fixture_batch`
- `validation.chain_revalidation`

Each adapter declares: input schema, output schema, max targets, max bytes, max runtime, memory class, rate limit, network behavior, policy activity, and whether it is passive or active. Unknown adapters fail closed.

### Job lifecycle

`PENDING -> LEASED -> DISPATCHED -> RUNNING -> RESULT_STAGED -> VERIFIED -> COMMITTED`

Terminal states: `BLOCKED_POLICY`, `REJECTED_SCOPE`, `FAILED_RETRYABLE`, `FAILED_FINAL`, `EXPIRED`, `CANCELLED`.

- Northflank creates a deterministic idempotency key from program, adapter, scope/policy digests, input digest and logical work cursor.
- A lease includes owner, expiry, attempt and fencing token. Only the current fencing token may commit a result.
- GitHub worker independently fetches fresh program details and structured scope immediately before execution.
- Every target is revalidated against exact scope and asset-specific instructions before requests. Authorization is rechecked during long-running adapters and after execution.
- Worker validates every emitted endpoint/result against current scope before staging.
- Northflank verifies manifest identity, adapter/version, job ID, policy/scope digests, output schema, byte cap and checksum before accepting.
- Duplicate dispatches and duplicate results are idempotent. A replay cannot advance a cursor twice.
- A lost runner or expired artifact is retried from the last committed checkpoint, never from an assumed in-memory state.

## 3. GitHub-backed storage

Use two distinct storage roles:

### Durable state store (private repository)

A dedicated private GitHub repository is the durable object store. It contains only encrypted blobs and a small non-sensitive index/manifest. It must not be the public Hunter350 source repository.

- Encrypt each payload client-side with the existing dedicated `HUNTER350_HEAVY_RESULT_KEY` or a separately rotated storage key; never reuse the account-vault key.
- Object names are content-addressed (SHA-256) and reveal no program, target, finding title or account identifier.
- Store immutable encrypted objects under bounded shards; update a compact manifest with expected previous revision (compare-and-swap).
- Manifest records schema, object digest, ciphertext byte count, sequence, creation time, retention class and previous manifest digest.
- Use atomic write/verify/readback. Reject conflicting manifest heads; reload and reconcile rather than force-pushing.
- Keep a compact coordinator index locally for fast startup, but the GitHub manifest is the recovery source.
- Periodically compact old event records into encrypted snapshots. Preserve enough append-only history to audit deduplication and retries.
- Set explicit retention and storage quotas; garbage collection must only remove objects unreachable from every retained manifest/snapshot.

The storage repository and narrowly scoped token are an operator setup prerequisite. Token permissions must be limited to that private repository (Contents read/write); do not place a broad token in workflow logs or job payloads.

### Temporary result transport (Actions artifacts)

Actions artifacts are transport, not the database:
- encrypt before upload;
- upload only the encrypted result file;
- short retention is acceptable for handoff;
- verify artifact name, job ID, schema, ciphertext checksum and authentication tag before decrypting;
- if expired, recover from durable state or safely re-run the idempotent job;
- never depend on Actions cache for durable correctness (cache eviction is expected).

### Payload classes

| Data | Storage |
|---|---|
| Job state, cursor, retry, lease | encrypted durable manifest/event objects |
| Research snapshot and knowledge ledger | encrypted snapshots + append-only events |
| Raw tool output / large intermediate data | encrypted short-retention artifact; discard after normalization |
| Verified compact result | encrypted durable object; compact digest/index locally |
| Credentials, cookies, account secrets, vault keys | never stored in job objects or artifacts |
| Operator PoC email | existing protected email outbox; no auto-submission |

## 4. Research state and memory migration

The current `research.json` and SQLite knowledge database are local to Northflank. Migrate them in controlled stages; do not replace them with one giant JSON document or load a full remote snapshot into RAM on every cycle.

1. Define versioned event schemas for queue, cursor, result, knowledge and checkpoint changes.
2. Add a streaming, bounded serializer and encrypted object writer/reader. Enforce maximum record size, collection count, nesting depth, total bytes and decompressed bytes.
3. Export a consistent local snapshot plus a high-water event sequence. Upload encrypted snapshot and verify its digest.
4. Replay events after the high-water mark; compare row counts/digests and cursor identities.
5. Enable remote durable writes with local compact journal as a write-through safety buffer.
6. Read remote state on startup using bounded streaming and materialize only the active program/job window.
7. Keep a rollback pointer to the last verified snapshot. Do not delete the existing local files until multiple restart/recovery cycles pass and the operator has verified deployment health.
8. Move SQLite knowledge into sharded append-only events plus periodic encrypted snapshots, or retain a deliberately small local index backed by remote immutable history. Do not attempt SQLite over the GitHub Contents API.

Northflank's resident state target is a compact index and bounded active window, not the entire research history. The worker must never download or decrypt a large artifact just to print status.

## 5. Resource classes and execution placement

Initial resource classes are conservative and must be calibrated by CI and runner telemetry:

| Class | Examples | Placement |
|---|---|---|
| `COORDINATOR` | discovery, queue, policy refresh, status | Northflank |
| `LIGHT_IO` | one low-impact scoped HTTP posture check | Northflank |
| `MEDIUM_BATCH` | bounded passive recon / endpoint batches | GitHub when measured peak exceeds local reserve |
| `HEAVY` | Nuclei, browser crawl, broad recon, large fixture/chain batch | GitHub Actions |
| `MEMORY_INTENSIVE` | large parsing/correlation or research compaction | GitHub Actions with bounded streaming |

The Northflank process reserves memory for Python, SQLite/local index, heartbeat and safety margin. A heavy job must never start locally. Use cgroup peak/RSS telemetry to establish thresholds and prove the 512 MiB envelope under repeated cycles.

## 6. Security invariants

- Published program policy and exact scope always take precedence over operator preference.
- No testing after a policy denial, authorization revocation, scope mismatch, rate-limit signal or safety stop.
- No arbitrary commands, dynamic workflow selection, shell interpolation of target values, or untrusted executable content.
- No secret values in manifests, logs, artifacts, caches, commit history or issue bodies.
- Encrypted data uses authenticated encryption; verify identity, schema, checksum and encryption tag before parsing.
- Bound compressed and decompressed sizes to prevent archive bombs; reject path traversal and duplicate archive members.
- Enforce TLS, fixed GitHub API host, validated endpoint paths and strict timeouts.
- Separate worker permissions: source checkout read-only; Actions artifact write only where needed; durable store token limited to its private repo.
- No automatic HackerOne report submission. Candidate PoC/evidence is emailed to the operator for manual review.
- Public PoC references remain hypotheses, never proof or authorization.

## 7. Work split (parallel tracks with explicit contracts)

These tracks can be developed independently after the shared protocol/schema is agreed. Integration is serialized at the end.

### Track A — coordinator and scheduler
**Owns:** `worker.py`, `autonomous.py`, coordinator queue/lease module, status logs.
**Deliver:** bounded job queue, idempotent dispatch, lease/fencing semantics, polling, retry/backoff, compact status; no heavy subprocess on Northflank.
**Depends on:** protocol schema from Track 0 and storage client contract from Track C.
**Acceptance:** restart-safe queue; duplicate dispatch/result tests; coordinator-only memory regression under 512 MiB.

### Track B — execution adapters and workflows
**Owns:** `upstream_tools.py`, `nuclei_runner.py` integration, browser/fixture/chain adapters, GitHub Actions workflows.
**Deliver:** typed allow-listed adapters, runner setup, current policy/scope revalidation, resource/time/output caps, encrypted result packaging.
**Depends on:** protocol schema and security invariants.
**Acceptance:** adapter contract tests; no arbitrary command path; local Nuclei remains disabled; every adapter has a scope/policy test and output-bound test.

### Track C — durable encrypted GitHub storage
**Owns:** storage client, private state repository contract, manifest/CAS protocol, artifact transport and garbage collection.
**Deliver:** immutable encrypted objects, bounded streaming, checksums, manifest revision checks, retry-safe writes, recovery and retention.
**Depends on:** storage schema and key/secrets naming agreement.
**Acceptance:** tamper, wrong-key, duplicate, CAS-conflict, oversized input, interrupted upload and recovery tests; no plaintext sensitive data in GitHub.

### Track D — research memory and knowledge migration
**Owns:** `research_memory.py`, `research_knowledge.py`, migrations and compaction.
**Deliver:** event/snapshot model, streaming import/export, local active-window index, staged migration/rollback.
**Depends on:** Track C durable object interface and Track A checkpoint semantics.
**Acceptance:** old-state migration fixtures, count/digest parity, restart at each migration boundary, bounded memory and no dropped cursor/knowledge events.

### Track E — security, quality and observability
**Owns:** policy/scope contract tests, threat model, CI workflows, resource tests, operational health metrics.
**Deliver:** cross-track security tests, dependency/code scanning, 512 MiB coordinator regression, hosted-runner resource checks, safe diagnostic logs.
**Depends on:** protocol schema; tests can start immediately against the schema draft.
**Acceptance:** Ruff, Bandit, dependency audit, full unit suite, CodeQL, production image smoke test, 512 MiB regression; no secret leakage; zero automatic HackerOne submissions.

### Integration owner — one end-to-end release
Integrate only after A–E pass their contracts. Run a migration rehearsal against a copy of existing state, restart/recovery rehearsal, one passive recon job and one approved fixture job. Confirm Northflank remains coordinator-only, all heavy tasks run on hosted runners, durable state recovers after artifact expiry, PoC email handoff works, and `hackerone_submissions=0`.

## 8. Delivery order

1. **Protocol freeze:** schemas, adapter registry, state transitions, resource classes, error taxonomy.
2. **Storage foundation (C) + security contracts (E):** build encrypted object/manifest protocol and threat tests.
3. **Coordinator (A) + worker adapters (B):** wire dispatch and bounded execution against the stable contract.
4. **Memory migration (D):** export/import, dual-write verification, remote recovery, then switch authority.
5. **End-to-end integration:** failure injection, expiry, retries, duplicate jobs, policy change during execution, memory pressure and worker restart.
6. **Release:** merge only when all required CI checks pass; deploy via Northflank after merge and verify live logs before declaring migration complete.

## 9. Definition of done

- Northflank continuously runs only coordinator/light-I/O responsibilities and stays within the 512 MiB limit with headroom.
- Nuclei and every measured heavy adapter execute on GitHub-hosted runners; no heavy fallback silently runs locally.
- Research snapshots, knowledge history, checkpoints and job state survive Northflank restarts via encrypted GitHub-backed durable storage.
- Artifact expiry, runner interruption and duplicate dispatch do not lose work or duplicate committed results.
- Current policy/scope is revalidated before, during and after execution.
- Raw outputs and sensitive evidence are bounded, encrypted before upload and deleted according to retention.
- Operator notifications and manual PoC review remain intact; automatic HackerOne submissions remain disabled.
- All required CI/security checks pass on the exact PR head SHA. No claim of completion is made before the Northflank deployment is verified.
