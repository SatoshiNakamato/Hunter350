# Hunter-350

Hunter-350 discovers public HackerOne bounty programs and emails a digest. This update adds an evidence-first report builder for researcher-collected findings, including cross-linked vulnerabilities and a detailed PoC/evidence email.

**Important implementation status:** program discovery is automated. The current HTTPS observer is only a low-rate root-page/header observation against a fixed Hookdeck allowlist; it is not a general-purpose vulnerability scanner, does not test arbitrary HackerOne programs, and cannot independently establish high severity or discover/validate vulnerability chains. The report builder does not scan targets or execute PoCs. It validates and formats evidence that has already been collected during authorized, non-destructive testing.

## What the report builder does

- Produces a detailed email-ready report with program and target links, scope/policy links, vulnerability descriptions, reproduction steps, PoC evidence, demonstrated impact, severity rationale, remediation, and limitations.
- Links findings using stable IDs so individual weaknesses and their combined attack path can be reviewed together.
- Requires each finding to be marked as authorized, non-destructive, and impact-demonstrated before the report is sent.
- Redacts common authorization, cookie, bearer-token, and API-key strings from evidence.
- Does not automatically raise severity because findings are chained.
- Has no HackerOne submission function. Reports are emailed to you for manual review only.

A chain must be demonstrated, not merely hypothesized. Use researcher-owned accounts, synthetic data, and controlled resources. Never test outside current program scope or perform destructive actions, denial of service, persistence, brute force, or access/extraction of real users' data.

## GitHub setup

1. Open **Settings → Secrets and variables → Actions**.
2. Under **Repository secrets**, add:
   - `HACKERONE_USERNAME` and `HACKERONE_API_TOKEN`
   - `SMTP_HOST` = `smtp.gmail.com`
   - `SMTP_PORT` = `587`
   - `SMTP_USER` = your Gmail sending address
   - `SMTP_APP_PASSWORD` = your Gmail App Password
3. Under **Repository variables**, optionally add `ALERT_TO`. If omitted, the existing fallback address is used.
4. Open **Actions → Hunter-350 HackerOne discovery → Run workflow** and choose `test-email` or `discover`.

The discovery workflow runs on its existing schedule at minutes 17 and 47 of each hour (UTC).

## Prepare and email a detailed PoC report

The JSON schema/template is at `reports/finding-template.json`. Copy it to a private working file, replace the examples with actual sanitized evidence, and include all findings in the chain. For each finding, supply:
- `scope_authorized: true`, `non_destructive: true`, and `impact_demonstrated: true` only when these statements are genuinely supported.
- Exact HTTPS target and current HackerOne policy/scope URLs.
- Reproduction steps, impact actually demonstrated, severity rationale, evidence, references, remediation, and limitations.
- `related_ids` to connect findings, plus a chain assessment explaining the complete dependency and impact.

Run from the repository root:

```bash
python -m hunter350 --report path/to/private-findings.json
```

This validates the input and emails the detailed report using the existing SMTP secrets/environment. Do not commit real vulnerability evidence, credentials, cookies, tokens, or private PoC data to the public repository. The report command never submits to HackerOne.

## Existing discovery behavior

The read-only HackerOne API request lists public programs accepting submissions, with open scope and bounty offers. Minimum bounty values are only shown when explicitly returned by the API; unknown is not treated as zero. Always re-open the current program page and verify eligibility, scope, exclusions, and safe-harbor terms before testing.

## Tests

```bash
python -m unittest discover -s tests -v
python -m hunter350 --discover
python -m hunter350 --test-email
```

## Current limitations

- No general autonomous vulnerability discovery or exploit validation across HackerOne programs is implemented yet.
- No automatic report submission, account access, or communication with program owners is implemented.
- Public duplicate checks cannot reveal private or undisclosed reports.
- A report's claimed severity must be checked against the specific program's rubric and the demonstrated impact.

## Official API reference

https://api.hackerone.com/hacker-resources/
