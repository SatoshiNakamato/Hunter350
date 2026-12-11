# Hunter-350

Hunter-350 discovers public HackerOne bounty programs, retrieves current structured scope, performs bounded low-impact reconnaissance, correlates observations across scheduled runs, and includes a controlled single-account authorization-boundary validator. It emails findings and PoCs to the researcher. **It never submits reports to HackerOne.**

## Autonomous background operation

GitHub Actions is the background runner; no phone, Termux session, Voroa worker, or always-open browser is required while scheduled workflows are enabled.

- Every hour at minute 17 UTC: discover public, open-submission bounty programs and email the digest.
- Reconnaissance sends one unauthenticated HTTPS GET and one CORS OPTIONS preflight per selected URL. It does not crawl, enumerate paths/subdomains, follow redirects, collect response bodies, authenticate, or mutate data.
- A sanitized cross-run fingerprint store is restored and saved using GitHub Actions cache. It retains only program handle, scope reference, query-free HTTPS URL, observation type/detail, timestamps, and counts. It does not store credentials, response bodies, or account data.
- Emails distinguish new and recurring observations. Repeated observations are deduplication signals, not confirmed vulnerabilities or exploit chains.

GitHub may delay scheduled workflows, and scheduled Actions can be disabled by GitHub after long periods of repository inactivity. Check the Actions tab for actual run status.

## Scope and discovery

- Uses HackerOne's live `/v1/hackers/programs/{handle}/structured_scopes` endpoint.
- Requires both `eligible_for_submission=true` and `eligible_for_bounty=true`.
- Enforces exact URL path boundaries; wildcard assets are not expanded or guessed.
- Skips unsupported asset types and does not infer scope from `open_scope`.
- Selects public, open-submission bounty programs independently of reward size.

## Stage 1 — bounded reconnaissance and cross-run correlation

The worker observes eligible URL/domain roots only. Missing headers, banners, and CORS posture are low-confidence leads, not confirmed vulnerabilities. The correlation store fingerprints repeat observations across runs and helps suppress repeated noise. It does not infer vulnerability impact from configuration posture.

## Stage 2 — controlled authorization validation

`hunter350/validation.py` adds an evidence-limited authenticated-versus-anonymous check for accidental public exposure of a researcher-owned resource. It is deliberately not an arbitrary exploit runner:

- The target must match a current HackerOne structured-scope asset eligible for both submission and bounty.
- The current program policy must be present and must not clearly prohibit automated testing.
- A private plan names the program, exact target URL, scope reference, a researcher-owned resource ID, a unique synthetic marker, and one token environment-variable name.
- One researcher-controlled account token is read from the runtime environment; the token is never placed in the plan or report.
- Exactly two HTTPS GET requests are made to the same resource: first with the researcher's token as the authenticated control, then without authentication. Redirects are disabled, response size is capped at 64 KiB, and no writes or state changes are attempted.
- A positive result requires the synthetic marker to be returned in both responses. This proves unauthenticated access to that researcher-owned resource only; it does not establish cross-account exposure or access to other users' data.
- Only status, selected safe headers, body hashes, and marker presence are retained. Response bodies and tokens are not emailed or persisted.

This module currently runs only when explicitly invoked with a private validation plan. The scheduled worker does **not** run authenticated tests automatically because a researcher-owned synthetic fixture and its exact endpoint must be configured per program. Never put personal or real-user account credentials into GitHub secrets for this purpose.

### Private validation plan

Create a private JSON file outside the repository. Example structure:

```json
{
  "program_handle": "your-program",
  "scope_reference": "the-current-structured-scope-reference",
  "target_url": "https://app.example.com/api/items/{{resource_id}}",
  "resource_id": "synthetic-resource-id-created-by-you",
  "expected_synthetic_marker": "H350-SYNTHETIC-UNIQUE-12345",
  "token_env": "HUNTER350_TEST_TOKEN"
}
```

The exact URL must already be in current eligible structured scope. Create the resource yourself while signed in to your authorized account and place the unique marker in it. Set the one token environment variable in your private runtime, then run:

```bash
export HUNTER350_TEST_TOKEN='your-researcher-account-test-token'
python -m hunter350 --validate-plan /private/path/validation-plan.json
```

Do not commit the plan, tokens, test data, screenshots, or real PoC evidence to this repository.

## Stage 3 — evidence-backed chain reporting

The report validator distinguishes related findings from a demonstrated vulnerability chain.

- Every component must independently pass report validation: current authorized scope, non-destructive testing, reproduction steps, evidence, and demonstrated impact.
- A chain requires explicit dependency edges between known finding IDs.
- Every edge must be marked demonstrated and include a concrete dependency description.
- The case must include separate end-to-end chain evidence and an explicit demonstrated-combined-impact flag.
- Merely listing related IDs or describing a hypothetical path is rendered as related findings, not a confirmed chain.
- Combined severity is never automatically escalated.

This is strict report validation and correlation—not yet a general-purpose multi-class exploit-validation engine. Additional safe, program-specific validators and synthetic fixtures remain future development work.

## GitHub setup

Open https://github.com/SatoshiNakamato/Hunter350/settings/secrets/actions

Existing required secrets:
- `HACKERONE_USERNAME`
- `HACKERONE_API_TOKEN`
- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_USER`
- `SMTP_APP_PASSWORD`

Optional repository variable: `ALERT_TO`.

## Run manually

Open https://github.com/SatoshiNakamato/Hunter350/actions/workflows/hunter350.yml → Run workflow:
- `discover`: email the public program list.
- `scan`: run bounded structured-scope reconnaissance and cross-run correlation.
- `test-email`: test SMTP.

Local commands:

```bash
python -m hunter350 --discover
python -m hunter350 --scan --scan-assets 12
python -m hunter350 --validate-plan /private/path/validation-plan.json
python -m hunter350 --test-email
python -m unittest discover -s tests -v
```

## Manual HackerOne submission only

Every report email is for your review. No HackerOne report is created or submitted. Verify current policy/scope, reproduce the PoC yourself, assess the program severity rubric, and submit manually only if the evidence supports it.

## API references

- HackerOne Hacker API — https://api.hackerone.com/hacker-resources/
- HackerOne program scope and eligibility — https://docs.hackerone.com/en/articles/8593105-asset-details-and-scoping
