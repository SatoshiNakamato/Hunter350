# Hunter350 autonomous research setup

## Operating model

- Gemini proposes repository improvements and opens pull requests.
- GitHub Actions runs tests, hourly program discovery, and the six-hour research schedule.
- Hunter350 rechecks current program eligibility, published policy, and structured scope before its controlled authorization validator makes requests.
- The researcher reviews the evidence email and submits any report manually. Hunter350 never submits reports or merges code.

## Required one-time configuration for active scheduled validation

The scheduled workflow deliberately contacts no target until all of the following are configured:

### Repository variables

- `HUNTER350_AUTOMATION_APPROVED=true`: set only after you personally review the current program policy and decide automated testing is permitted.
- `HUNTER350_PROGRAM_ALLOWLIST=program-handle`: exact HackerOne program handle for the one program covered by the private plan. Do not use wildcards or a comma-separated broad list for the initial setup.
- `HUNTER350_PRIOR_APPROVAL_CONFIRMED=true`: set only if the program explicitly requires prior approval and you have received it. Leave unset otherwise.

### Repository secrets

- `HUNTER350_VALIDATION_PLAN_JSON`: private JSON plan described below.
- `HUNTER350_ACCOUNT_A_TOKEN`: token for a researcher-controlled test account A.
- `HUNTER350_ACCOUNT_B_TOKEN`: token for a separate researcher-controlled test account B.

These are credentials for two test accounts on the target application, not two HackerOne accounts. Never put tokens in the plan JSON, repository files, issues, or email evidence.

### Private validation plan example

Replace every example value with a real, researcher-controlled test resource and the current structured-scope reference. Store the JSON as the `HUNTER350_VALIDATION_PLAN_JSON` Actions secret.

```json
{
  "program_handle": "your-approved-program",
  "scope_url": "https://hackerone.com/your-approved-program",
  "scope_reference": "CURRENT_STRUCTURED_SCOPE_REFERENCE",
  "target_url": "https://api.example.com/v1/objects/{{resource_id_b}}",
  "resource_id_b": "researcher-created-synthetic-resource-id",
  "expected_synthetic_marker": "H350-UNIQUE-SYNTHETIC-MARKER-2026",
  "account_a_token_env": "HUNTER350_ACCOUNT_A_TOKEN",
  "account_b_token_env": "HUNTER350_ACCOUNT_B_TOKEN",
  "accounts_are_distinct_researcher_owned": true
}
```

Account B owns the synthetic resource. Account A is the separate researcher-controlled account used to test whether the resource is improperly accessible across accounts. The validator performs two identical account-A/account-B comparison pairs (four GET requests total), requires the marker to be visible to both accounts in both pairs, disables redirects, caps each response at 64 KiB, and does not retain response bodies. A positive result is emailed for manual review only.

The plan must reference a current eligible URL/DOMAIN structured-scope entry. Wildcards are not expanded. The validator stops if the program is not currently public, open for submissions, bounty-eligible, the scope reference changed, or the target URL is outside the exact structured scope.

## Schedule and persistence

- Public program discovery: hourly.
- Controlled validation: every six hours, only after the explicit variables and private plan are configured.
- Research memory: saved in GitHub Actions cache between scheduled runs. Cache eviction can occur; this is persistence for duplicate/research continuity, not a permanent database.
- Failure notifications: an email is attempted after a failed scheduled/manual workflow if SMTP remains configured.
- Manual workflow dispatch: Actions → Hunter-350 HackerOne discovery and autonomous research → Run workflow → choose `hunt`.

## Current validator coverage

The active scheduled network validator is cross-account authorization testing using two researcher-owned accounts and one synthetic resource. The validator registry also supports evidence qualification for SSRF, injection, XSS, business-logic, and authentication findings. Those other classes currently require evidence collected through a program-authorized test workflow; the registry does not automatically send generic payloads for them. A class is not treated as confirmed merely because a signal or checklist exists.

The evidence pipeline ranks demonstrated impact, compares stable root-cause fingerprints, and builds chains only when every dependency has reproduced evidence and combined impact. Repeated fingerprints are marked for duplicate review, not automatically discarded. Distinct root causes on the same endpoint remain separate.

## No automatic submission

No code path submits to HackerOne. Validated evidence is emailed to the configured researcher address for review and manual submission. No AI-generated pull request is auto-merged.
