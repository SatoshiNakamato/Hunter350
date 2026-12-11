# Hunter-350

Hunter350 discovers eligible public HackerOne bounty programs, randomly selects one for policy triage, qualifies researcher-collected evidence, correlates validated findings, builds evidence-backed vulnerability chains, and emails PoCs for manual submission. **It never submits reports to HackerOne and never merges Gemini pull requests.**

## Background automation

GitHub Actions is the background runner. No phone, Termux session, Voroa worker, or always-open browser is required while scheduled workflows are enabled.

- Every hour at minute 17 UTC: discover public, open-submission bounty programs.
- Every six hours: randomly select one discovered public bounty program and email its policy status for review. No manually maintained program allowlist is required.
- Every Monday at 14:23 UTC: Gemini proposes repository improvements; changes are tested and opened as pull requests for human review.
- Pull-request tests run without HackerOne, SMTP, Gemini, or target-account secrets.
- Research memory uses GitHub Actions cache; cache eviction is possible.
- Failed scheduled/manual runs attempt an operational email alert.

GitHub may delay scheduled workflows and may disable them after long repository inactivity. Check Actions for actual run status.

## One HackerOne identity only

Use your one existing HackerOne researcher account and API token. Do not create another HackerOne account or KYC identity.

**Random program selection is not permission to test.** The current scheduled coordinator discovers programs, randomly selects one, triages the published policy, and emails the selection. It makes **zero requests to target applications**. This is deliberate until class-specific active validation is implemented and each program's policy, safe-harbor terms, structured scope, asset instructions, exclusions, and researcher eligibility have been checked.

A legacy two-target-account authorization validator remains manual/optional only. It is not part of scheduled operation. One account's successful access to its own resource cannot prove cross-account IDOR/BOLA.

## Configuration

Repository variable:
- HUNTER350_AUTOMATION_APPROVED=true: enables scheduled HackerOne discovery and random program selection. It does not authorize or enable active target testing.

Existing secrets:
- HACKERONE_USERNAME
- HACKERONE_API_TOKEN
- SMTP_HOST
- SMTP_PORT
- SMTP_USER
- SMTP_APP_PASSWORD
- GEMINI_API_KEY

Optional variable: ALERT_TO.

HUNTER350_PROGRAM_ALLOWLIST is no longer required for program selection.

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

    python -m hunter350 --discover
    python -m hunter350 --hunt
    python -m hunter350 --scan --scan-assets 12
    python -m hunter350 --evidence-package /private/path/evidence-package.json
    python -m hunter350 --test-email
    python -m unittest discover -s tests -v

The legacy --validate-plan two-account validator is optional/manual and is not used by the scheduled workflow.

## References

- HackerOne Hacker API — https://api.hackerone.com/hacker-resources/
- HackerOne program scope — https://docs.hackerone.com/en/articles/8593105-asset-details-and-scoping
