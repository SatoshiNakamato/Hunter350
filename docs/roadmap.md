# Hunter350 evolution roadmap

Operator-approved improvement plan. Implemented items are checked with the
PR that delivered them; pending items note what they need before work can
start. The engineering bot may append evidence and propose updates; register
closure states and blocker classifications are operator-controlled.

## Self-evolution capabilities (operator directive: the bot repairs, improves, and extends itself)

- [x] Engineering-agent autonomy loop: propose → validate (compile + full
  suite) → independent review → draft PR; green on every outcome path
  (#177–#183, #185).
- [x] Manual engineering-agent dispatch: `autonomous-engineering.yml` is
  dispatch-only (no schedule trigger at
  `ec30bcffbccfb51f58fcd35eef63f36a0b62d655`); earlier weekly/daily cadence
  notes were stale.
- [x] Technique-tips library learned from operator field tips, hot-loading,
  class-filtered prompt injection (#188), plus the daily public tip-source
  refresh loop and engineering-agent tip conversion mandate (#189).
- [x] Scope-diff watcher: the program's published scope is snapshotted daily
  and diffed; new/removed/re-instructed assets are logged and recorded as
  research anomalies so newly exposed surface is hunted automatically
  (`self_evolution.watch_scope_changes`, #192).
- [x] Coverage heat-map: discovered-vs-tested endpoints (privacy-minimal
  fingerprints against the knowledge-store test ledger) and per-class
  research statistics, logged every cycle and trended on /data
  (`self_evolution.coverage_heatmap`, #192).
- [x] Finding-triggered tip creation: EVIDENCE_CAPTURED outcomes are drafted
  as guardrailed runtime tips (deduped per class+host, capped), immediately
  usable in research prompts; the engineering agent may promote them into
  the committed library (`self_evolution.draft_tips_from_proven_findings`,
  #192).

## Problem register

Closure states are distinct and must not be collapsed:

- `CODE-COMPLETE`: merged with required CI green on the exact head SHA.
- `DEPLOYED-VERIFIED`: expected running revision and verified startup
  identity evidenced.
- `OPERATIONALLY-CLOSED`: relevant expected behaviour demonstrated.

`Field verification` is a separate disposition, not a closure state:
`REQUIRED` or `NOT APPLICABLE`. Each `NOT APPLICABLE` must record its
reason and explicit operator acceptance; approval of this documentation
revision is not blanket acceptance of future N/A exceptions. `N/A`
never implies `OPERATIONALLY-CLOSED` or waives `DEPLOYED-VERIFIED` for
runtime-reachable fixes. `OPERATIONALLY-CLOSED` requires demonstrated
behaviour or a separate, explicitly justified operator-approved closure
decision; an N/A disposition alone is not that decision. Record observed facts with
sources, hypotheses separately, and unknowns. Include exact build revision
and `boot_id` when available. The bot may append evidence and propose
updates; closure-state and blocker-classification changes are
operator-only. Critical blockers (security, authorization,
backup-integrity, publication-safety) pause affected operations;
independent safe engineering may continue only when it cannot interfere
with the blocker or safeguards.

### PRB-001 — Stranded expired publication gate blocks encrypted backups

- Blocker: critical (publication-safety/backup-integrity). Publication is
  already fail-closed; confirmed recovery execution remains paused pending
  live verifications. Independent safe engineering may continue when it
  cannot interfere with the blocker or safeguards.
- Closure states: `CODE-COMPLETE` yes (#392; gate-held verification
  hardening #400); `DEPLOYED-VERIFIED` no; `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED`.
- Observed facts: operator-reported diagnostics show a writer gate,
  `gate_operation=unknown`, manifest generation `12458`, acquired
  `2027-01-01T22:44:02Z`, and no snapshot overwritten. Repository-verified:
  recovery is CLI-only and confirmation-gated, uses one CAS tombstone,
  then requires verified backup read-back and generation checks before
  reporting success. Operator-supplied Northflank logs for a later boot
  (running revision `82f9c7e7a017c0125ddf177305430210808311a1`,
  `boot_id` `b041e1d92f114028bf409ad734735eb2`, startup identity
  `VERIFIED`) show the same expired writer gate blocking the required
  encrypted backup, the first cycle failing in `research_memory.py`, no
  snapshot overwritten, and no successful recovery report. That revision
  predates the #400 merge, so it is not deployment evidence for #400.
- Hypotheses: the previous holder died without releasing (unconfirmed).
- Unknowns: production revision/startup identity for a #400-containing
  build; other state-credential holders; volume access mode; exact-build
  Job selectability; health-check replacement behaviour; local/remote
  byte equality; any live service command override.
- Confirmed root cause (mechanism): the fail-closed anti-stealing gate
  remains owned after expiry until operator recovery. The holder-death
  cause remains unconfirmed.
- Fix: PR #392, exact head
  `40a02fd612976358d01cafb339a3a6ce39e458bb`; merge
  `d7eaee8ddefc45f52994ad3a0fdfe79224a793a1`. Additional hardening:
  PR #400, exact head `3232935322aab7397a34e9408313a7d5b1691989`; merge
  `8e90e4b20b0774ef8f155e3ee717d54c5f3a5989` on previous base
  `82f9c7e7a017c0125ddf177305430210808311a1`. It holds the writer gate
  across backup publication and read-back verification so a cooperating
  competitor cannot interleave after the tombstone. Changed files:
  `hunter350/gate_recovery.py`, `hunter350/research_state_sync.py`,
  `tests/test_publication_gate_recovery.py`,
  `docs/ENCRYPTED_STATE_REPOSITORY.md`.
- Exact-head CI evidence (#392): `offline-512mb` SUCCESS; `Identify affected
  runtime images` SUCCESS; `Compile, fixture contracts and complete unit
  suite` SUCCESS; `Ruff, Bandit and dependency vulnerability audit`
  SUCCESS; `GitHub CodeQL whole-repository analysis` SUCCESS;
  `Production image build and isolated worker startup smoke test`
  SUCCESS; `Cached approved fixture Docker build` SKIPPED; `CodeQL`
  SUCCESS.
- Exact-head CI evidence (#400): `offline-512mb` SUCCESS; `Identify
  affected runtime images` SUCCESS; `Compile, fixture contracts and
  complete unit suite` SUCCESS; `Ruff, Bandit and dependency
  vulnerability audit` SUCCESS; `GitHub CodeQL whole-repository
  analysis` SUCCESS; `Production image build and isolated worker startup
  smoke test` SUCCESS; `Cached approved fixture Docker build` SKIPPED;
  `CodeQL` SUCCESS.
- Regression tests: `tests/test_publication_gate_recovery.py`
  (`test_cas_conflict_race_fails_closed_and_never_reports_success`,
  `test_successful_cleanup_verifies_backup_and_generation`,
  `test_recovery_holds_gate_during_backup_verification`,
  `test_no_automatic_cleanup_on_startup_or_save`) and gate/CAS/fencing
  tests in `tests/test_state_repository.py`.
- Applicable deployment evidence: none recorded for a #400-containing
  build. The operator-supplied revision/`boot_id` pair above predates
  the #400 merge and still shows the expired gate with no recovery, so
  it is not deployment or operational evidence for #400.
- Remaining closure requirements: supply the live exclusivity, volume,
  build, and health-check evidence; run the diagnostic and confirmed
  procedure only under operator control; record exclusivity evidence and
  the recovery summary. The resumed-worker `VERIFIED` evidence must match
  the recovery path actually used: Path A (paused service + one-off Job)
  requires a new `boot_id` and the unchanged expected revision; Path B
  (verified worker freeze + SIGCONT) requires the same `boot_id` to have
  resumed, with process continuity verified and the unchanged expected
  revision. For the identical-backup edge, closure evidence is the
  documented worker-verified backup rather than a generation advance
  alone.
- Corrective action PRB-001.1 (former PRB-005, dissolved here): local
  fake-store probes reproduced
  `failed/gate_not_empty_after_recovery` and
  `recovered_unverified/backup_verification_failed:StateConflictError`
  when a worker acquired the gate between tombstone and verification; no
  corruption resulted because gate/manifest CAS serialize publishers.
  Hypotheses: none outstanding. Unknowns: the live Northflank controls
  listed for PRB-001. Confirmed root cause: the earlier procedure assumed
  exclusivity instead of constructing it. Fix: corrected operator
  procedure delivered, plus PR #400 code hardening (exact head and merge
  above) that constructs the exclusivity by holding the writer gate
  across backup publication and read-back verification. Regression
  tests: implementation classifications plus
  `test_recovery_holds_gate_during_backup_verification` in
  `tests/test_publication_gate_recovery.py`; the procedure itself has no
  automated test. Deployment evidence: none for a #400-containing build.
  Remaining: satisfy the PRB-001 live gates; closes only with PRB-001.

### PRB-002 — hCaptcha snapshot tests broke CI after program removal

- Blocker: none.
- Closure states: `CODE-COMPLETE` yes (#397); `DEPLOYED-VERIFIED`: no
  claim; `OPERATIONALLY-CLOSED` no.
- Field verification: `NOT APPLICABLE` — operator-accepted disposition.
  Reason: this was a CI snapshot-test defect, not a production-behaviour
  defect; exact-head CI is the relevant completion evidence.
- Observed facts: after #396 removed hCaptcha, two snapshot tests failed
  with `FileNotFoundError: programs/hcaptcha/policy.md`. PR #397 exact
  head `f0a9e3dc52bbfb14d66bc3dc3d3fdba3ec09bae8` has check rollup
  7 `SUCCESS`, 1 `SKIPPED` and merged as
  `ec30bcffbccfb51f58fcd35eef63f36a0b62d655`.
- Hypotheses: none outstanding.
- Unknowns: none for this CI defect.
- Confirmed root cause: snapshot tests still referenced the removed
  hCaptcha program files.
- Fix: PR #397, exact head above; merge
  `ec30bcffbccfb51f58fcd35eef63f36a0b62d655`.
- Regression tests:
  `tests/test_account_access.py::test_liquid_web_policy_snapshot_keeps_account_creation_closed`;
  `tests/test_account_lifecycle.py::test_liquid_web_snapshot_permits_none`.
- Applicable deployment evidence: exact-head CI above. No production
  revision/startup evidence is claimed or required for this CI-only
  defect.
- Remaining closure requirements: none for this CI defect once the
  `NOT APPLICABLE` disposition is recorded. Do not relabel as
  `OPERATIONALLY-CLOSED`; any separate Liquid Web field verification is
  separate work.

### PRB-003 — Exponent-token overflow in `preserve_raw_response`

- Blocker: none.
- Closure states: `CODE-COMPLETE` yes (#394); `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `NOT APPLICABLE` — the operator has explicitly
  accepted this disposition for this entry, conditional on the
  zero-caller fact recorded below. Reason: the affected utilities have
  no runtime callers in the repository at the base, so there is no
  field-runtime behaviour to observe. This acceptance is limited to
  this entry and stated reason, does not waive any separately applicable
  deployment verification, and does not automatically close the problem.
  Reassess if a runtime caller is added.
- Observed facts: independent review reproduced `OverflowError` on huge
  numeric and exponent tokens. At the base above,
  `preserve_raw_response` and `capture_source_version` have definitions
  only and zero callers in `hunter350/`.
- Hypotheses: none outstanding.
- Unknowns: whether a future caller will use these utilities; there is no
  present field-runtime behaviour to observe.
- Confirmed root cause: pre-fix numeric-token assessment could overflow
  on unbounded decimal/exponent inputs.
- Fix: PR #394, exact head
  `fe40359010e25731eff6d9dff8d90a624039c061`; merge
  `d56eaddcb2d7da1592405890d9536148bb449756`. Fix uses bounded string
  token assessment.
- Exact-head CI evidence: `offline-512mb` SUCCESS; `Identify affected
  runtime images` SUCCESS; `Compile, fixture contracts and complete unit
  suite` SUCCESS; `Ruff, Bandit and dependency vulnerability audit`
  SUCCESS; `GitHub CodeQL whole-repository analysis` SUCCESS;
  `Production image build and isolated worker startup smoke test`
  SUCCESS; `Cached approved fixture Docker build` SKIPPED; `CodeQL`
  SUCCESS.
- Regression tests: `tests/test_methodology_upgrades.py`
  (`test_huge_numeric_token_overflow_is_bounded_not_raised`,
  `test_exponent_overflow_tokens_are_preserved`,
  `test_preserve_raw_response_binds_exact_bytes`).
- Applicable deployment evidence: none; no runtime caller or field
  deployment is claimed.
- Remaining closure requirements: reassess this conditional
  `NOT APPLICABLE` disposition if a runtime caller is added. N/A alone
  does not close the problem or imply `OPERATIONALLY-CLOSED`.

### PRB-004 — HAR sweep leaked scalars under sensitive keys

- Blocker: none now; evidence-privacy relevant.
- Closure states: `CODE-COMPLETE` yes (#393);
  `DEPLOYED-VERIFIED` no (still required); `OPERATIONALLY-CLOSED` no.
- Field verification: `NOT APPLICABLE` — the operator has explicitly
  accepted this disposition for this entry. Reason: no suitable field
  signal currently demonstrates the redaction behaviour. This acceptance
  is limited to this entry and stated reason; it covers separate
  field-behaviour observation only, does not waive deployment
  verification, and does not automatically close the problem. Deployment
  verification remains `REQUIRED`.
- Observed facts: reproduction showed scalar leaves under sensitive keys
  surviving the HAR sweep. `_har_sweep` is runtime-reachable from
  `hunter350/reporting.py` at the base above. No worker-visible signal
  distinguished fixed/unfixed behaviour in the available evidence.
- Hypotheses: none outstanding.
- Unknowns: whether historical outputs contained affected scalar values;
  not established here.
- Confirmed root cause: the HAR sweep did not redact scalar leaves under
  sensitive keys.
- Fix: PR #393, exact head
  `206bbd6d4b7a8b9ca2f44a08f3d38f709c879f28`; merge
  `48387b0f190d01d7f4c03f3ee7b8617871722a9f`.
- Exact-head CI evidence: `offline-512mb` SUCCESS; `Identify affected
  runtime images` SUCCESS; `Compile, fixture contracts and complete unit
  suite` SUCCESS; `Ruff, Bandit and dependency vulnerability audit`
  SUCCESS; `GitHub CodeQL whole-repository analysis` SUCCESS;
  `Production image build and isolated worker startup smoke test`
  SUCCESS; `Cached approved fixture Docker build` SUCCESS; `CodeQL`
  SUCCESS.
- Regression tests:
  `tests/test_selective_bughunter_capabilities.py`
  (`test_sweep_redacts_numeric_scalars_under_sensitive_keys`,
  `test_sweep_redacts_nested_scalar_types_under_sensitive_keys`).
- Applicable deployment evidence: operator-supplied Northflank logs
  (supplied by the operator; not independently retrieved by the agent)
  show running revision
  `82f9c7e7a017c0125ddf177305430210808311a1`, startup identity
  `VERIFIED`, and `boot_id`
  `b041e1d92f114028bf409ad734735eb2`. That revision includes the
  PR #393 merge `48387b0f190d01d7f4c03f3ee7b8617871722a9f`. Because
  `_har_sweep` is runtime-reachable, this supplies the expected-revision
  plus verified-startup-identity evidence the entry required, so a
  `DEPLOYED-VERIFIED` update is proposed here for operator acceptance;
  the closure line above is unchanged pending that operator-controlled
  decision.
- Remaining closure requirements: operator acceptance of the supplied
  deployment evidence above is still required before any
  `DEPLOYED-VERIFIED` update. Do not mark
  `OPERATIONALLY-CLOSED` without demonstrated behaviour or a separate,
  explicitly justified operator-approved closure decision; N/A alone is
  not that decision and does not automatically close the problem.

### PRB-006 — Field-observation intake quality

- Blocker: operational; no operation is paused by this entry alone.
- Closure states: `CODE-COMPLETE` no; `DEPLOYED-VERIFIED` no;
  `OPERATIONALLY-CLOSED` no.
- Field verification: `REQUIRED` to demonstrate the practice in an actual
  field report.
- Observed facts: log-viewer overlap initially suggested duplicate worker
  cycles; bounded diagnostic lines resolved the ambiguity.
- Hypotheses: observation records separating facts, hypotheses, and
  unknowns, with exact build revision and `boot_id` when available,
  prevent recurrence. Confirm or refute in subsequent field reports.
- Unknowns: effectiveness until demonstrated; whether filtered exports
  by `boot_id` are available in each actual reporting workflow.
- Confirmed root cause: ambiguous viewer presentation and unstructured
  intake for that incident, not duplicate execution.
- Fix: working practice adopted; no code change and no fix SHA.
- Regression tests: not applicable (procedural practice).
- Applicable deployment evidence: none; no runtime change.
- Remaining closure requirements: demonstrate the method in an actual
  field report, then obtain operator closure. Keep open until then.

## Pending operator input

- Webhook notifications (Telegram/Discord): one quiet summary message per
  PROVEN finding only. Needs a webhook URL from the operator. Email and log
  channels remain active meanwhile.
- Weekly progress report email: coverage trend, candidates found/validated,
  reports ready for review. Needs the operator's preferred weekday.

## Standing invariants (never relaxable by any roadmap item)

- Published program prohibitions always win, including over the operator's
  standing authorization.
- CAPTCHA, MFA, and email/phone verification are never bypassed; testing
  whether a control is enforced server-side (with researcher-owned
  accounts) is permitted research.
- Maximum two researcher-owned accounts per program; credentials live only
  in the encrypted persistent vault.
- Findings are reported only with independently captured, reproducible
  evidence; nothing is ever automatically submitted to any external platform.
- Discovery and scanning stay bounded, origin-restricted, and
  non-destructive; resource guards keep the worker below OOM thresholds.
