# Hunter350 single-researcher research setup

## Operating model

- Use your one existing HackerOne researcher account and its API token for program discovery.
- Gemini proposes repository improvements; GitHub Actions runs tests and scheduled program/policy monitoring.
- Hunter350 checks public program eligibility, current published policy, and your exact program allowlist.
- You collect evidence only through activities expressly permitted by the program, using your own account, resources, synthetic data, and sandbox/test workflows.
- Hunter350 qualifies evidence, checks impact, compares duplicates, builds only proven chains, and emails qualifying PoCs.
- You manually review and submit any report. No automatic HackerOne submission or automatic code merge.

## No second account requirement

You do not need a second HackerOne account, a second KYC identity, or another bank account. Do not create another HackerOne identity.

The scheduled research workflow is now **single-researcher evidence mode**. It performs program discovery and policy monitoring only. It makes zero target-application requests and does not require two target-account tokens.

A separate legacy two-account authorization validator remains an explicitly manual/optional capability for a future situation where a program permits two researcher-controlled test accounts on the target application. It is not called by the scheduled workflow and is not required for Hunter350 to run.

## Required repository variables

- `HUNTER350_AUTOMATION_APPROVED=true`: set only after reviewing the current program policy. This enables program monitoring, not active target testing.
- `HUNTER350_PROGRAM_ALLOWLIST=exact-program-handle`: exact public HackerOne program handle(s), separated by commas only if you have reviewed each program.

No `HUNTER350_ACCOUNT_A_TOKEN`, `HUNTER350_ACCOUNT_B_TOKEN`, or private two-account validation plan is required for scheduled operation.

## Scheduled operation

- Hourly: discover eligible public bounty programs.
- Every six hours: recheck allowlisted program eligibility and published policy; record which programs are ready for researcher-collected evidence.
- Weekly: Gemini may propose code changes through a pull request; tests run before human review.
- Research memory is stored using GitHub Actions cache. Cache eviction is possible, so it is continuity support rather than permanent archival storage.
- Failure notifications are emailed when SMTP is configured.

The scheduled research coordinator makes **zero target requests**. It does not claim to autonomously discover vulnerabilities by itself. Active vulnerability testing must be implemented per class and only where program policy explicitly permits it.

## Evidence and vulnerability classes

Evidence qualification supports authorization, SSRF, injection, XSS, business logic, and authentication/session findings. These are not all autonomous active scanners. Each finding needs reproducible, concrete evidence of a real security failure and impact, using only researcher-controlled data and permitted test environments.

For single-account work, prioritize:
- Session and authentication checks involving your own account and sessions.
- Authorization checks on resources you created or control, without attempting access to another user's data.
- Input validation using benign, non-destructive test values.
- XSS checks using harmless researcher-controlled canaries in a permitted test context.
- Business-logic checks only in sandbox/test flows with synthetic value.
- SSRF checks only where the program expressly permits a researcher-controlled callback test.

A single-account observation cannot prove cross-account IDOR/BOLA. Such a claim must remain unconfirmed unless an authorized comparison is available. Do not infer unauthorized access from a successful request to your own resource.

## Manual evidence ingestion

Use a reviewed, sanitized evidence package with:

```bash
python -m hunter350 --evidence-package /private/path/evidence-package.json
```

The evidence pipeline rejects incomplete class proof, checks impact gates, marks possible duplicates for human review, and builds chains only from reproduced dependencies with combined-impact evidence.

## Manual-only submission

Hunter350 never submits HackerOne reports. Email is for your review. Reconfirm current policy and scope, reproduce the PoC, compare possible duplicates, and submit manually only if the evidence supports it.
