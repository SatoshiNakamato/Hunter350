# Hunter-350

Hunter350 discovers eligible public HackerOne bounty programs, performs scope-bound research, validates controlled authorization findings, correlates evidence, builds vulnerability chains, and emails validated PoCs for manual submission. **It never submits reports to HackerOne and never merges Gemini pull requests.**

## Background automation

GitHub Actions is the background runner. No phone, Termux session, Voroa worker, or always-open browser is required while scheduled workflows are enabled.

- Every hour at minute 17 UTC: discover public, open-submission bounty programs and email the digest.
- Every six hours: run the impact-first research coordinator. It contacts no target until a researcher-approved program allowlist, private validation plan, and test-account credentials are configured.
- Every Monday at 14:23 UTC: Gemini proposes repository improvements; changes are tested and opened as pull requests for human review.
- Pull-request tests run without HackerOne, SMTP, Gemini, or target-account secrets.
- Scheduled research memory is persisted using GitHub Actions cache. Cache eviction is possible, so it is continuity support rather than permanent archival storage.
- Failed scheduled/manual runs attempt an operational email alert.

GitHub may delay scheduled workflows and may disable them after long periods of repository inactivity. Check the Actions tab for actual run status.

## Scope and program discovery

- Uses HackerOne's public program API and current structured-scope endpoint.
- Requires both `eligible_for_submission=true` and `eligible_for_bounty=true`.
- Enforces exact URL path boundaries; wildcard assets are not expanded or guessed.
- Skips unsupported asset types and does not infer scope from `open_scope`.
- Program selection is independent of bounty size.
- Missing policy, prohibited automation, changed scope, or a program outside the explicit allowlist blocks target requests.

## Active scheduled authorization validation

The first active scheduled validator tests cross-account read authorization using two distinct researcher-controlled test accounts and one synthetic resource.

- The exact target must match a current structured-scope asset eligible for both submission and bounty.
- The current program must be public, open for submissions, and bounty-eligible.
- The program's published policy is rechecked. A missing policy or explicit automation prohibition blocks testing. If prior approval is required, the separate prior-approval variable must be confirmed.
- The plan must explicitly confirm that both test accounts are distinct and researcher-controlled.
- Two identical Account A / Account B comparison pairs are performed: four HTTPS GET requests total.
- Both accounts must retrieve the same unique synthetic marker in both pairs for a positive cross-account read result.
- Redirects are disabled, each response is capped at 64 KiB, and response bodies/tokens are not retained.
- A positive result enters the impact gate, duplicate tracker, evidence pipeline, and email reporting. No HackerOne report is submitted.

See [AUTONOMOUS_RESEARCH.md](AUTONOMOUS_RESEARCH.md) for exact GitHub variables, secrets, and the private JSON plan format.

## Evidence validators

`hunter350/validators.py` supports evidence qualification for:

- Authorization / BOLA / IDOR
- SSRF
- Injection
- XSS
- Business logic
- Authentication and session boundaries

The scheduled active network validator currently implements cross-account authorization. The other validator types require evidence collected through a program-authorized test workflow; a checklist or signal alone is not a confirmed vulnerability. The evidence gate requires scope, policy permission, reproducibility, a real security failure, demonstrated impact, researcher-controlled data, checked alternatives, and a concrete evidence artifact.

## Vulnerability chaining and impact ranking

- `hunter350/vulnerability_chaining.py` ranks validated impact classes and constructs attack paths from independently validated findings.
- Every chain dependency must be explicitly proven, reproducible, and supported by its own evidence artifact.
- Co-occurrence, shared hosts, and similar fingerprints do not create chain edges.
- `hunter350/evidence_pipeline.py` integrates evidence qualification, duplicate comparison, chain analysis, and consolidated PoC email.
- Duplicate fingerprints use program, target-path hash, root cause, and impact class. A repeat is marked for duplicate review, not automatically discarded. Different root causes on the same endpoint remain distinct.
- Impact priority is an internal triage score, not CVSS or a prediction of HackerOne severity or bounty.

## Gemini self-maintenance

Gemini can propose code changes and tests in non-protected modules. GitHub Actions compiles and tests proposals, then opens a pull request. Security-critical modules, workflows, permissions, secrets, and existing tests are protected. No automatic merge is enabled.

## Required existing secrets

- `HACKERONE_USERNAME`
- `HACKERONE_API_TOKEN`
- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_USER`
- `SMTP_APP_PASSWORD`
- `GEMINI_API_KEY`

Optional repository variable: `ALERT_TO`.

## Additional configuration for scheduled active validation

Repository variables:
- `HUNTER350_AUTOMATION_APPROVED=true` only after reviewing the exact current program policy.
- `HUNTER350_PROGRAM_ALLOWLIST=program-handle` with the exact approved program handle.
- `HUNTER350_PRIOR_APPROVAL_CONFIRMED=true` only when the program requires prior approval and you have obtained it.

Repository secrets:
- `HUNTER350_VALIDATION_PLAN_JSON`
- `HUNTER350_ACCOUNT_A_TOKEN`
- `HUNTER350_ACCOUNT_B_TOKEN`

The two account tokens are for separate test accounts on the target application, not additional HackerOne accounts. Never commit tokens, plans, or private PoC evidence. The scheduled workflow makes no target requests until the approval variable, allowlist, and plan are all present.

## Run manually

Open [Hunter350 Actions](https://github.com/SatoshiNakamato/Hunter350/actions/workflows/hunter350.yml) → Run workflow:
- `discover`: email the public program list.
- `hunt`: run the controlled research coordinator.
- `test-email`: test SMTP.

Local commands:

```bash
python -m hunter350 --discover
python -m hunter350 --scan --scan-assets 12
python -m hunter350 --validate-plan /private/path/validation-plan.json
python -m hunter350 --evidence-package /private/path/evidence-package.json
python -m hunter350 --test-email
python -m unittest discover -s tests -v
```

## Manual HackerOne submission only

Every report email is for researcher review. No HackerOne report is created or submitted. Recheck current program policy and scope, reproduce the PoC, compare duplicates, assess the program's severity rubric, and submit manually only when the evidence supports it.

## API references

- HackerOne Hacker API — https://api.hackerone.com/hacker-resources/
- HackerOne program scope and eligibility — https://docs.hackerone.com/en/articles/8593105-asset-details-and-scoping
