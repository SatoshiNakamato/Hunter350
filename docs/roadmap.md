# Hunter350 evolution roadmap

Operator-approved improvement plan. Implemented items are checked with the
PR that delivered them; pending items note what they need before work can
start. The engineering bot may update this document as items land.

## Self-evolution capabilities (operator directive: the bot repairs, improves, and extends itself)

- [x] Engineering-agent autonomy loop: propose → validate (compile + full
  suite) → independent review → draft PR; green on every outcome path
  (#177–#183, #185).
- [x] Daily self-repair cadence: the autonomous engineering workflow runs
  daily (17:04 UTC) instead of weekly (#192).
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
