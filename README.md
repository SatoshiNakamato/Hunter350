# Hunter-350

Hunter-350 discovers public HackerOne bounty programs, retrieves current structured scope, performs bounded low-impact reconnaissance, and now includes a controlled differential authorization-validation stage. It emails findings and PoCs to the researcher. **It never submits reports to HackerOne.**

## Scope and discovery

- Uses HackerOne's live `/v1/hackers/programs/{handle}/structured_scopes` endpoint.
- Requires both `eligible_for_submission=true` and `eligible_for_bounty=true`.
- Enforces exact URL path boundaries; wildcard assets are not expanded or guessed.
- Skips unsupported asset types and does not infer scope from `open_scope`.
- Selects public, open-submission bounty programs independently of reward size.

## Stage 1 — bounded reconnaissance

The scheduled worker selects one program and observes at most 12 eligible URL/domain roots. It performs one unauthenticated HTTPS GET per target and a single CORS preflight. It does not follow redirects, crawl, enumerate paths/subdomains, collect response bodies, or mutate data. Missing headers, banners, and CORS posture are leads only, not confirmed vulnerabilities.

## Stage 2 — controlled authorization validation

`hunter350/validation.py` adds an evidence-limited differential test for cross-account read authorization failures. It is deliberately not an arbitrary exploit runner:

- The target must match a current HackerOne structured-scope asset eligible for both submission and bounty.
- The current program policy must be present and must not clearly prohibit automated testing.
- A private local plan must name the program, exact target URL, scope reference, a synthetic Account-B resource ID, and a unique synthetic marker.
- Two distinct researcher-controlled test-account tokens are read from environment variables; tokens are never placed in the plan or report.
- Exactly two HTTPS GET requests are made to the same resource: once as Account A and once as Account B. Redirects are disabled, response size is capped at 64 KiB, and no writes or state changes are attempted.
- A positive result requires the synthetic marker to be returned to both accounts, with Account B establishing that the resource exists and Account A demonstrating cross-account access.
- Only status, selected safe headers, body hashes, and marker presence are retained. Response bodies and tokens are not emailed or persisted.

This is a first controlled validation module, not a claim that every vulnerability class is implemented. It does not test real-user data, payment flows, account takeover, privilege escalation, SSRF, injection, or destructive workflows. Those require separate program-specific, policy-approved modules and synthetic fixtures.

### Private validation plan

Create a private JSON file outside the repository. Example structure:

```json
{
  "program_handle": "your-program",
  "scope_url": "https://hackerone.com/your-program",
  "scope_reference": "the-current-structured-scope-reference",
  "target_url": "https://app.example.com/api/items/{{resource_id_b}}",
  "resource_id_b": "synthetic-resource-id-created-by-you",
  "expected_synthetic_marker": "H350-SYNTHETIC-UNIQUE-12345",
  "account_a_token_env": "H350_ACCOUNT_A_TOKEN",
  "account_b_token_env": "H350_ACCOUNT_B_TOKEN"
}
```

The exact URL must already be in current eligible structured scope. The resource must be created by you under Account B and contain the unique marker. Use only two accounts you control and follow the current program policy. Set the two token environment variables in your private runtime, then run:

```bash
export H350_ACCOUNT_A_TOKEN='your-account-a-test-token'
export H350_ACCOUNT_B_TOKEN='your-account-b-test-token'
python -m hunter350 --validate-plan /private/path/validation-plan.json
```

Do not commit the plan, tokens, test data, screenshots, or real PoC evidence to this repository. For GitHub Actions, first add a private plan/secret handoff mechanism; the current scheduled workflow intentionally does not run authenticated validation automatically.

## Evidence, PoCs, and chaining

The detailed report builder supports independently evidenced findings and related finding IDs. A chain is reportable only when each component is independently supported, the dependency path is reproducible, and combined impact is demonstrated. Linking findings does not automatically raise severity. Emails include reproducible steps, evidence hashes/markers, impact boundaries, and manual review reminders. Never include real-user data or secrets.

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
- `scan`: run bounded structured-scope reconnaissance.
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
