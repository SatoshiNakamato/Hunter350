# GitHub worker offload architecture (as implemented)

This document is the reconciled design record for issues #263–#267. It
describes the implementation on `main` plus PR #388 — not the earlier
PR #268 blueprint, whose duplicate store and second encryption key were
intentionally not adopted (see "Key contract").

## Topology

- **Northflank worker (512 MiB)** remains the coordinator and the only
  holder of live research state (`/data/research.json`, local SQLite
  knowledge index, cursors). It dispatches bounded typed jobs, polls
  results, and commits verified outcomes into its durable cursor. No
  heavy subprocesses run beside Chromium on the worker.
- **GitHub Actions** executes allow-listed typed workloads
  (`workflow_dispatch` with a bounded encrypted request, encrypted
  result artifact, 1-day retention). Actions artifacts are transport
  only — never durable storage.
- **Private state repository** (`HUNTER350_STATE_REPOSITORY`) holds the
  encrypted durable state: snapshot chunks/manifest, coordinator queue
  and migration documents, all via the canonical
  `GitHubEncryptedStateStore`.

## Canonical components

| Component | File | Role |
|---|---|---|
| Encrypted state store | `hunter350/state_repository.py` | Immutable content-addressed objects (≤512 KiB), snapshot manifest with prior-sha CAS, encrypted CAS documents (≤256 KiB), bounded retry on manifest CAS conflicts, dry-run-default garbage collection that never deletes referenced objects |
| Job protocol | `hunter350/job_protocol.py` | Schema-v1 typed manifests; adapter allow-list distinguishes *declared* from *implemented*; only implemented adapters validate |
| Job coordinator | `hunter350/remote_job_coordinator.py` | Single-slot lease queue on the store's `remote-jobs` document: fencing tokens, lease/deadline expiry reclaim, bounded claim budget, retry backoff, idempotent fence-protected commits, bounded terminal retention (100 most recent; active rows never pruned) wired into the worker cycle |
| Coordinator service | `hunter350/remote_job_service.py` | Worker-lifecycle integration for remote Nuclei: dispatch recording/reconciliation, adoption after cursor loss, lease-expiry maintenance, result commit, failure release. Opt-in (`HUNTER350_REMOTE_COORDINATOR_ENABLED`, default off) and fail-soft; the pre-existing cursor flow stays authoritative for execution progress |
| Heavy executor | `hunter350/heavy_executor.py` | Production Nuclei adapter: dispatch/poll/execute with policy+scope revalidation (`BLOCKED_POLICY`), request identity binding, encrypted handoff under `HUNTER350_HEAVY_RESULT_KEY` |
| State migration | `hunter350/research_state_migration.py` | Bounded staged snapshots (research JSON + knowledge SQLite via backup API) with per-source high-water marks, read-back parity verification, non-destructive restore, reference gathering for GC |

## Key contract (single canonical design)

- `HUNTER350_STATE_ENCRYPTION_KEY` — the **only** key for durable
  encrypted state storage (snapshot chunks, coordinator documents,
  migration chunks).
- `HUNTER350_HEAVY_RESULT_KEY` — scoped to the heavy-executor
  request/result handoff only. Never used for durable storage.
- `HUNTER350_STATE_GITHUB_TOKEN` — restricted to the private state
  repository (Contents read/write). `HUNTER350_GITHUB_TOKEN` —
  Actions dispatch/poll on this repository. The two are not
  interchangeable.

## Adapter status (#264)

| Adapter | Status | Evidence / precise blocker |
|---|---|---|
| `nuclei.scan` | **Implemented** (production) | `heavy_executor.dispatch/poll/execute_nuclei_*`, `.github/workflows/heavy-nuclei.yml`, autonomous cursor integration, deadline reclaim at 6000 s |
| `recon.subfinder_passive`, `recon.amass_passive` | Declared, fail-closed | Typed scope-checked runners exist (`upstream_tools.run_passive_*`) and run locally under resource guard in `engine.py`. **Blocker:** engine consumes results synchronously inside the pagination-sensitive wildcard block; async offload needs a durable pending-request seam in engine state that does not exist yet and cannot be introduced safely without live rehearsal. Local execution is a guarded MEDIUM_BATCH stage gated on the binary being present |
| `recon.httpx_scoped`, `recon.katana_scoped`, `recon.tlsx_scoped` | Declared, fail-closed | Runners exist (`upstream_tools.run_httpx_inventory` etc.) but have **zero production call sites** — no measured consumer workload exists to offload. **Blocker:** no stage invokes them; adding a consumer plus offload in one change would be unverifiable |
| `browser.recon_scoped` | Declared, fail-closed | `browser.py` is a serialized Chromium service coupled to Northflank memory watchdogs/headroom and produces evidence artifacts consumed locally. **Blocker:** no typed bounded result contract exists for browser recon, and exclusivity is a local 512 MiB design constraint |
| `validation.fixture_batch` | Declared, fail-closed | `approved_fixture_validators.py` calls an operator-configured HTTPS fixture service (`HUNTER350_APPROVED_FIXTURES`). **Blocker:** endpoint reachability and secret distribution from GitHub-hosted runners is an operator deployment/security decision; the service is not assumed public |
| `validation.chain_revalidation` | Declared, fail-closed | `chain_executor.execute_chain_revalidation` takes a caller-injected validator callable and local plans/state. **Blocker:** no standalone typed request/result contract; validation semantics live in the injecting caller |

Unimplemented adapters fail closed in `JobManifest.validate()` and in
`deterministic_job_id()`. No adapter accepts arbitrary commands or
arbitrary workflow inputs. Per-adapter bounds (time/output) are carried
in the manifest (`timeout_seconds`, `output_limit_bytes`) and enforced
by the executor pattern proven by `nuclei.scan`.

## Research migration design (#266)

- **Active window stays local.** `ResearchMemory` state (programs,
  findings, cursors, history — all inside the bounded `research.json`,
  compacted on every save) and the SQLite knowledge index are the live
  working set on Northflank `/data`. Remote storage holds verified
  snapshots and coordination documents, not a live writable database.
- **Dual-write where it exists today:** `ResearchMemory.save()` fsyncs
  locally, then publishes the encrypted snapshot remotely with
  read-back decode verification (`research_state_sync`), coalesced to
  a 60–3600 s cadence. Knowledge events flow research-memory → local
  spool → SQLite. The knowledge SQLite is additionally backed up by
  periodic parity-verified encrypted snapshots published from the
  save path on the same coalesced cadence (see below). This is
  snapshot replication, not per-mutation row-level dual-write:
  direct `KnowledgeStore` writes (startup seeding in `worker.py`,
  `public_research.py`, `self_evolution.py`) do not trigger it, so a
  snapshot can lag those mutations until the next save-path sync.
- **Staged migration:** `--stage-state-snapshot` copies the research
  JSON and a consistent SQLite backup, uploads encrypted
  content-addressed chunks (≤512 KiB, 32 MiB/source cap), and commits
  a CAS manifest whose per-source **high-water marks** (SHA-256, byte
  count, SQLite integrity + per-table row counts) are verified by
  read-back parity before success is reported. Re-staging identical
  content is idempotent; interruption at any boundary (chunk upload,
  manifest commit, restore copy) leaves the previous verified state
  intact and is resumable.
- **Rollback:** staging never modifies sources; restore refuses to
  overwrite existing destinations unless explicitly requested and
  installs via temp-file + fsync + link. Rollback is therefore
  "keep using local state" — no flag day, no automatic cutover.
- **Retention/GC:** migration history retains the last 8 snapshots for
  the rollback window. `collect_unreferenced_objects` (dry-run by
  default) reclaims orphan chunks from interrupted uploads while
  always preserving snapshot-manifest, coordinator, and migration
  references.

## Dispatch idempotency boundary

The worker dispatches to GitHub Actions before recording the dispatch
in the coordinator/cursor (the coordinator is a mirror of an
externally-paced flow), so exactly-once *external* dispatch is not
claimed in the abstract. The concrete duplicate window is closed by
the workflow protocol itself: `dispatch_nuclei_job` derives a
deterministic `request_id` from (handle, scan_digest, start_offset,
attempt) and, before posting, looks up recent runs by the
`Heavy Nuclei {request_id}` title — a crash between POST and durable
recording re-dispatches with the same attempt, hits the existing run,
and returns its id instead of posting a second run. Residual limits:
dedupe sees the last 100 workflow runs (single-slot concurrency makes
>100 intervening runs from this one worker impossible in practice),
and a failure-driven attempt increment intentionally mints a new run.

## Runtime memory accounting (Northflank)

What the Northflank observations do and do not prove (cgroup-v2
semantics; see the kernel cgroup-v2 documentation):

- `memory.current` includes page cache. A stat breakdown measured at
  one moment (e.g. substantial inactive/active file cache alongside
  ~101 MB Python RSS, operator-supplied 2026-12-31) describes memory
  composition *at that moment only*.
- `memory.peak` is a lifetime high-water mark since cgroup creation.
  Its value having reached the ~488 MB limit records that usage once
  approached the limit; the composition (anon vs file cache vs
  kernel) at the moment the peak was set was not captured and cannot
  be reconstructed from later snapshots. The historical peak's exact
  cause is therefore **unproven**.
- `memory.events.max` counts how often usage was about to exceed
  `memory.max`. An observed value of 1950 proves repeated
  approach-to-limit pressure episodes; it does not count successful
  reclamations, identify what was reclaimed, or prove page cache was
  the cause. Zero `oom`/`oom_kill` counters are encouraging (no OOM
  events recorded) but do not establish the pressure source either.

Admission decisions use cache-adjusted figures (`working_set` =
anon + active_file + shmem + resident kernel; headroom =
limit − working_set) rather than raw current; that guard behavior is
unchanged. For attribution going forward, measurements are labelled
by kind: the worker captures a startup baseline and reports
per-cycle `memory.events` deltas (`max`/`high`/`oom`/`oom_kill`/
`oom_group_kill`) plus cumulative counters, and heavy stages
(browser/Chromium, nuclei, validation, …) run under
`serialized_memory_stage`/`exclusive_memory_stage`, which snapshot
current/stat/working-set before and after and sample peaks during
the stage. A zero `peak_delta` once the lifetime peak is saturated
means only "no new high-water mark", not "no pressure" — recurring
pressure shows in the events deltas. Stage snapshots establish
correlation around a stage, not proof that the stage set the peak.
The offline 512 MiB CI workflow runs unit tests only (no Chromium,
live I/O, or tool subprocesses) and does not model production
workload pressure.

## Verification

Full suite, Ruff (CI selection), Bandit, dependency audit, CodeQL,
production image build + startup smoke, and the containerized
512 MiB offline workflow (including coordinator-only suites) run on
every PR. See PR #388 for run links on the exact head SHA.
