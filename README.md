# Hunter-350

Hunter-350 discovers public HackerOne bounty programs, chooses a program without ranking by bounty size, retrieves its current structured scope, and performs a small, low-impact HTTPS posture check against eligible scoped URL/domain assets. It emails the researcher a digest. It never submits reports to HackerOne.

## What changed

The old observer was tied to a fixed Hookdeck hostname allowlist. It has been replaced with HackerOne's live **structured scope** endpoint:
- GET /v1/hackers/programs/{handle}/structured_scopes
- Only assets marked eligible_for_submission=true and eligible_for_bounty=true are considered.
- Exact URL path boundaries are enforced. Wildcard assets are not expanded or guessed; CIDR, mobile, source-code, and other unsupported asset types are skipped.
- No target is derived from a program's open_scope flag alone.
- Programs are selected randomly, independently of minimum bounty.

## Recon checks and strict limits

Each run selects one public, open-submission bounty program and observes at most 12 eligible scoped URL/domain roots. Each target receives one unauthenticated HTTPS GET with a 2-second minimum delay. The worker:
- does not follow redirects;
- does not crawl links or enumerate paths/subdomains;
- does not send exploit payloads or mutate data;
- does not attempt login, brute force, password reset, or account takeover;
- does not collect response bodies;
- redacts cookie values and does not retain Set-Cookie values;
- skips a program if its policy text clearly prohibits automated scanning.

It records low-confidence posture observations such as missing security headers, cookie flags, and server banners. These are **leads, not confirmed vulnerabilities**. Missing headers or version banners alone are rarely bounty-eligible and do not establish high severity.

## What it does not do yet

This is not a full exploit-validation or autonomous vulnerability-chaining engine. It does not currently test authenticated business logic, IDOR, privilege boundaries, payment flows, or multi-step application workflows. Those require program-approved test accounts, program-specific authorization, and controlled test data. It will not access other users' data or perform destructive proof. Do not treat a posture observation as a validated finding or claim a higher severity without a demonstrated end-to-end impact.

The detailed report builder remains available for evidence that has been safely collected and verified. A chain requires independently supported findings, a reproducible dependency path, and actual combined impact. The report builder does not automatically escalate severity.

## GitHub setup

Open https://github.com/SatoshiNakamato/Hunter350/settings/secrets/actions

Required repository secrets:
- HACKERONE_USERNAME
- HACKERONE_API_TOKEN
- SMTP_HOST (Gmail: smtp.gmail.com)
- SMTP_PORT (Gmail: 587)
- SMTP_USER
- SMTP_APP_PASSWORD

Optional repository variable:
- ALERT_TO (defaults to the previously configured recipient)

## Run manually

Open https://github.com/SatoshiNakamato/Hunter350/actions/workflows/hunter350.yml → Run workflow:
- discover: email the public program list.
- scan: choose one program randomly and run bounded structured-scope recon.
- test-email: test SMTP.

The scheduled workflow discovers programs at minute 17 and performs a bounded recon run at minute 47 of each hour (UTC).

From a local environment with the same secrets configured:
\`\`\`bash
python -m hunter350 --discover
python -m hunter350 --scan --scan-assets 12
python -m hunter350 --test-email
python -m unittest discover -s tests -v
\`\`\`

## Detailed report email

Copy reports/finding-template.json to a private local file, fill it with real sanitized evidence, and run:
\`\`\`bash
python -m hunter350 --report path/to/private-findings.json
\`\`\`
The report is emailed to you for manual review. No HackerOne report is created or submitted. Never commit real vulnerability evidence, credentials, cookies, tokens, or private PoC data to this public repository.

## API references

- HackerOne Hacker API — https://api.hackerone.com/hacker-resources/
- HackerOne program scope and eligibility — https://docs.hackerone.com/en/articles/8593105-asset-details-and-scoping
