# Hunter-350

Hunter350 discovers eligible public HackerOne bounty programs, monitors program policy and scope, qualifies researcher-collected evidence, correlates validated findings, builds evidence-backed vulnerability chains, and emails PoCs for manual submission. **It never submits reports to HackerOne and never merges Gemini pull requests.**

## Background automation

GitHub Actions is the background runner. No phone, Termux session, Voroa worker, or always-open browser is required while scheduled workflows are enabled.

- Every hour at minute 17 UTC: discover public, open-submission bounty programs.
- Every six hours: recheck allowlisted program eligibility and published policy in single-researcher evidence mode.
- Every Monday at 14:23 UTC: Gemini proposes repository improvements; changes are tested and opened as pull requests for human review.
- Pull-request tests run without HackerOne, SMTP, Gemini, or target-account secrets.
- Research memory uses GitHub Actions cache; cache eviction is possible.
- Failed scheduled/manual runs attempt an operational email alert.

GitHub may delay scheduled workflows and may disable them after long repository inactivity. Check Actions for actual run status.

## One HackerOne identity only

Use your existing HackerOne account and API token. Do not create another HackerOne account or KYC identity.

The scheduled research coordinator makes **zero requests to target applications**. It does not require a second target account, Account A/B tokens, or a private two-account validation plan. It monitors the exact allowlisted programs and policy status, then waits for researcher-collected evidence.

A legacy two-target-account authorization validator remains manual/optional only. It is not part of scheduled operation. One account's successful access to its own resource cannot prove cross-account IDOR/BOLA.

## Configuration

Repository variables:
- `HUNTER350_AUTOMATION_APPROVED=true` only after reviewing the program's published policy. This enables program monitoring, not active target testing.
- `HUNTER350_PROGRAM_ALLOWLIST=exact-program-handle` with the exact approved handle(s).

Existing secrets:
- `HACKERONE_USERNAME`
- `HACKERONE_API_TOKEN`
- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_USER`
- `SMTP_APP_PASSWORD`
- `GEMINI_API_KEY`

Optional variable: `ALERT_TO`.

No second HackerOne account or target-account token is required.

## Evidence qualification

The evidence registry supports authorization, SSRF, injection, XSS, business logic, and authentication/session findings. These classes are not all autonomous active scanners. Evidence must demonstrate a real, reproducible security failure, concrete impact, researcher-controlled data, current scope, and policy permission. A signal or checklist alone is not a vulnerability.

For single-account research, use only your own account, sessions, resources, synthetic data, and permitted sandbox workflows. Do not attempt to access another user's data. Cross-account authorization findings remain unconfirmed unless an authorized comparison is available.

## Vulnerability chaining and reporting

- Chain dependencies must be explicitly proven, reproducible, and supported by evidence of combined impact.
- Co-occurrence, shared hosts, and similar fingerprints do not create chain edges.
- Possible duplicate fingerprints are flagged for human review, not automatically discarded.
- Impact priority is an internal triage score, not CVSS or a bounty prediction.
- Consolidated evidence emails are for manual review only. No HackerOne submission is performed.

## Manual commands

```bash
python -m hunter350 --discover
python -m hunter350 --scan --scan-assets 12
python -m hunter350 --evidence-package /private/path/evidence-package.json
python -m hunter350 --test-email
python -m unittest discover -s tests -v
```

The legacy `--validate-plan` two-account validator is optional/manual and is not used by the scheduled workflow.

## References

- HackerOne Hacker API — https://api.hackerone.com/hacker-resources/
- HackerOne program scope — https://docs.hackerone.com/en/articles/8593105-asset-details-and-scoping
