# Hunter350 autonomous research operating model

## Operating model

- Use your one existing HackerOne researcher account and its API token for program discovery.
- Gemini proposes repository improvements; GitHub Actions runs tests and scheduled discovery/policy triage.
- Hunter350 discovers public open-submission bounty programs and randomly selects one every six hours.
- The selected program's published policy is triaged and emailed for review.
- Program selection is not authorization. Before any target-side testing, current policy, safe-harbor terms, structured asset scope, asset-specific instructions, exclusions, and researcher eligibility must be confirmed.
- Hunter350 qualifies evidence, checks impact, compares duplicates, builds only proven chains, and emails qualifying PoCs.
- You manually review and submit any report. No automatic HackerOne submission or automatic code merge.

## No second account requirement

You do not need a second HackerOne account, a second KYC identity, or another bank account. Do not create another HackerOne identity.

The scheduled workflow no longer requires a manually maintained program allowlist. It discovers eligible public bounty programs and randomly selects one for policy triage.

## Current automation boundary

The current scheduled coordinator makes **zero target-application requests**. It does not yet autonomously discover or validate vulnerabilities. Random selection and public policy triage are now automated; active vulnerability research is a separate development stage.

A separate legacy two-target-account authorization validator remains explicitly manual/optional. It is not called by the scheduled workflow and is not required for Hunter350 to run.

## Required repository variable

- HUNTER350_AUTOMATION_APPROVED=true: enables scheduled program discovery and random selection only. It does not authorize target testing.

Existing secrets remain:
- HACKERONE_USERNAME
- HACKERONE_API_TOKEN
- SMTP_HOST
- SMTP_PORT
- SMTP_USER
- SMTP_APP_PASSWORD
- GEMINI_API_KEY

No HUNTER350_PROGRAM_ALLOWLIST, second HackerOne account, or target-account token is required for this stage.

## Evidence and vulnerability classes

Evidence qualification supports authorization, SSRF, injection, XSS, business logic, and authentication/session findings. These are not all autonomous active scanners. Each finding needs reproducible, concrete evidence of a real security failure and impact, using only researcher-controlled data and permitted test environments.

For single-account work, prioritize:
- Session and authentication checks involving your own account and sessions.
- Authorization checks on resources you created or control, without attempting access to another user's data.
- Input validation using benign, non-destructive test values.
- XSS checks using harmless researcher-controlled canaries in a permitted test context.
- Business-logic checks only in sandbox/test flows with synthetic value.
- SSRF checks only where the program expressly permits a researcher-controlled callback test.

A single-account observation cannot prove cross-account IDOR/BOLA. Such a claim must remain unconfirmed unless an authorized comparison is available.

## Manual evidence ingestion

Use a reviewed, sanitized evidence package with:

    python -m hunter350 --evidence-package /private/path/evidence-package.json

The evidence pipeline rejects incomplete class proof, checks impact gates, marks possible duplicates for human review, and builds chains only from reproduced dependencies with combined-impact evidence.

## Manual-only submission

Hunter350 never submits HackerOne reports. Email is for your review. Reconfirm current policy and scope, reproduce the PoC, compare possible duplicates, and submit manually only if the evidence supports it.
