# Bug-hunting methodology coverage

How the focused methodology upgrade maps onto Hunter350. Principle:
incorporate only genuine gaps; where the existing implementation already
covers an item adequately it is documented here and left unchanged. AI
output is hypothesis/triage only — human-led validation establishes
authorization, reproducibility, and impact. Prioritization signals never
override official scope, policy, or exclusions.

## Item-by-item mapping

### 1. AI handles repetitive work; investigation remains evidence-led

**Already covered; unchanged.**

- `hunter350/ai_analysis.py` sends sanitized, bounded endpoint
  inventories to the AI pool and accepts only hypotheses bound to exact
  inventory URLs/scope references; the autonomous loop states the AI may
  revise hypotheses but never authorize probes.
- `hunter350/adaptive_research.select_feedback_tasks` keeps only new
  hypotheses bound to endpoints already present in the observed
  inventory, so AI cannot invent surface.
- `hunter350/surface.py` inventories routes, parameters, and
  JS-declared methods from HTML/JS bundles (privacy-minimal static
  signals with line hashes; bundle source/secrets are not retained),
  and inventory digests surface what changed between cycles for manual
  investigation.
- `hunter350/research_intelligence.prioritize_tasks` ranks by impact
  class (authorization/authentication/IDOR/business logic at the top),
  evidence readiness, and corroboration — ranking work, never proof.
- Findings still require the evidence gates (`evaluate_finding`,
  `classify_finding`, typed proof contracts); no AI output is a finding.

### 2. Target prioritization

**Partially covered; one gap fixed.**

- Existing: programs come from the operator-curated local library
  (`program_library`); `self_evolution` re-fetches official scope/policy
  daily, diffs it, records `scope_watch_events`, and surfaces new surface
  as anomalies. All due programs are processed through a fair rotating
  queue (`rank_due_programs` / `rotate_due_programs`); wildcard scopes
  are inventoried via certificate-transparency cursors at one scoped
  asset per cycle (finer than 3–5-host groups) with resumable cursors.
- Gap fixed: programs whose **official** scope/policy changed within
  the last 30 days now rank first in each pass
  (`adaptive_research._recent_scope_change`, fail-closed on
  unparseable/future timestamps). The rotation cursor still guarantees
  every due program a turn. Signals come only from Hunter350's own
  official re-fetch diffs — third-party trackers are not consulted, and
  ordering never overrides eligibility (fresh scope/policy is still
  rechecked before any request).
- Not added: responsiveness/remediation-delay scoring. No authoritative
  field for it is currently fetched, and tracker values must not be
  assumed accurate. The fair queue already cycles every due program;
  revisit only with a reliable official source.

### 3. Access control and authentication first

**Already covered; unchanged.**

- Proof-contract classes exist for `authorization`, `authentication`,
  `idor`, `privilege_escalation`, `business_logic`, `oauth`, `jwt`
  (including `verification_failure_reproduced` for signing/verification
  mistakes on researcher-owned tokens), `account_recovery`, and `csrf`.
- SSRF impact is distinguished by what was actually accessed: report
  proof requires one of `local_file_read`, `internal_network_access`,
  or `third_party_data_accessed` (`class_proof_contracts`); a blind
  callback alone cannot qualify.
- Low/medium/high/unrated leads are retained and correlated
  (`chain_planner` keeps low/unrated components eligible;
  `discover_chains` requires proven edges — theoretical combinations
  are never promoted to impact).
- Deferred: an MCP/tool-server authentication class. Nothing in current
  program scope exercises MCP servers as targets, and Hunter350's own
  browser automation is scope-guarded rather than a tested trust
  boundary. Recommend a separate narrowly scoped task if MCP assets
  appear in official scope.

### 4. Signal triage

**Already covered; unchanged.**

- Weak primitives are retained, not auto-discarded:
  `classify_finding` returns `CHAIN_REQUIRED` for primitives such as
  missing headers/clickjacking/CORS/open redirect and `DOWNGRADE` where
  impact is only possible; policy-excluded classes are handled through
  the program-policy question. Self-XSS/rate-limit/blind-SSRF style
  signals fail the impact questions unless context shows real impact.
- Signals stay recorded in the test ledger/anomaly store, and
  `prioritize_tasks` applies diversity penalties so repeated weak work
  cannot displace stronger leads.

### 5. API method and version coverage

**Gap fixed (advisory visibility only).**

- Live state-changing probes (PUT/PATCH/DELETE, destructive actions)
  remain blocked by the existing capability policy, and accounts are
  never created by automation. That posture is unchanged.
- Gap: coverage reported tested endpoints without surfacing where
  method/version/bulk/GraphQL consistency review was still owed.
  `research_intelligence.method_variant_summary` now counts, from the
  in-cycle inventory only: object-identifier endpoints with no declared
  state-changing variant, versioned paths (v1/v2-style), bulk segments
  (export/batch/invite/...), and hosts exposing both GraphQL and REST
  routes. `self_evolution.coverage_heatmap` includes these counts
  (counts only — no URLs persisted). This is a manual/approved-fixture
  review prompt for inconsistent authorization across methods,
  versions, and interfaces; a hint is not evidence of a flaw.
  The counts are now also surfaced in the per-cycle coverage log line.
  Detection is heuristic and may over-count: any all-digit path segment
  (including a year such as `/blog/2027/`) reads as an object
  identifier, and "REST host" requires an `api`/`rest` path segment.
  A candidate means a variant was *not evidenced in inventory*, never
  that the server lacks it.

### 6. Evidence and source-version integrity

**Gaps fixed.**

- `evidence_provenance.capture_source_version(path)` records the exact
  tested source state for open-source targets via
  `git rev-parse HEAD` + `git status --porcelain` (argv form, bounded,
  never raises): full commit SHA, dirty-entry count, and a label derived
  from the SHA (`<sha12>` or `<sha12>+dirty`) — never a bare "latest".
  `findings.report_candidate` accepts this record and persists a
  validated copy (`tested_source_version`) only when the SHA is
  well-formed.
- HTTP evidence: `_request` in `autonomous_validation` now hashes the
  exact retained payload bytes (`body_sha256`) before the lossy
  UTF-8 decode; the two body-hash call sites prefer that exact-byte
  digest. Raw bodies are still not retained (privacy/memory posture
  unchanged).
- `evidence_provenance.preserve_raw_response(raw)` binds evidence to
  the exact bytes as received (SHA-256 + byte length) before parsing
  and preserves JSON numeric tokens above the JavaScript safe-integer
  range (2^53−1) as exact source strings, alongside the float64-rounded
  value a JavaScript `Number` consumer would display. Regression tests
  demonstrate `9007199254740993` rounding to `9007199254740992` under
  float64 while the raw token survives. A rounded display value must
  never be treated as proof of the original identifier. Tokens beyond
  float64 range report `js_rounded: "overflow"` instead of raising or
  inventing a rounded value. Integration note: `capture_source_version`
  and `preserve_raw_response` are operator/manual library utilities —
  no automatic runtime path invokes them (the hot validation path
  hashes exact bytes itself, above). `report_candidate` persists a
  tested-source record only when a caller supplies one. Wiring these
  into evidence intake deliberately awaits a safe existing integration
  point rather than an invented workflow.

### 7. Retesting

**Gap fixed (advisory).**

- `findings.due_retests(items, interval_days=14)` returns open
  leads/findings whose suggested 14-day retest interval has elapsed.
  Terminal statuses are excluded; missing/unparseable/naive/future
  timestamps fail closed (surfaced as due with
  `timestamp_unverified`). Every entry lists
  `revalidate_before_retest = [scope, policy, rate_limit,
  authorization]`: a reminder is never permission to retest, and the
  live validator already rechecks current scope/policy/authorization
  before any probe. Integration note: `due_retests` is likewise a
  library utility requiring operator/manual invocation — there is
  currently no safe existing surface that loads `findings.jsonl`
  (nothing in the runtime reads that file today), so no automatic
  scheduling, prompting, or probing was invented for it. Terminal
  matching is token-aware (`UNRESOLVED_LEAD` is open; `RESOLVED` is
  terminal), and identical entries are de-duplicated on
  `(program, target, title, observed_at)`.

## Limitations

- Method/version hints are inventory-based advisories: declared methods
  come from static discovery, so a "candidate" means *not evidenced*,
  not *absent on the server* and not *flawed*.
- Recent-change ranking uses Hunter350's own daily scope snapshots:
  changes are detected at snapshot granularity, and the 30-day window
  is about ordering research passes, not about eligibility.
- Source-version capture records commit + dirty count only (no file
  contents or modification paths), and applies where an operator points
  it at a local target tree; hosted targets are bound by the domain
  scope/policy digests already recorded per cycle.
- `preserve_raw_response` is opt-in evidence tooling with a 4 MiB
  preservation bound; it is not invoked on the hot validation path
  (512 MiB worker guard), which instead hashes exact retained bytes.
- Retest reminders are advisory scheduling; enforcement remains the
  existing per-request scope/policy/rate/authorization rechecks.
  `due_retests`, `capture_source_version`, and `preserve_raw_response`
  have no automatic runtime caller yet (see integration notes in
  items 6–7); they are tested library utilities for operator/manual
  invocation, not background workflows.
