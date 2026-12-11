# Hunter350 autonomous research operating model

## End-to-end workflow

1. Discover public, open-submission HackerOne bounty programs.
2. Randomly select among programs whose research cooldown has expired.
3. Require explicit automated-testing permission in the current program policy.
4. Fetch current structured scope and select only assets eligible for both submission and bounty.
5. Perform bounded, non-mutating reconnaissance and build a same-origin API/SPA inventory.
6. Send sanitized endpoint metadata to Gemini for hypothesis ranking. Gemini cannot authorize targets or trigger requests.
7. Convert allowlisted Gemini hypotheses into a bounded controlled-validation work queue. Each item is a task for researcher-controlled accounts, synthetic resources, approved callbacks, or sandbox fixtures; the queue itself makes no endpoint requests.
8. Ingest separately obtained evidence, run class-proof and impact gates, compare possible duplicates, and chain only reproduced dependencies with demonstrated combined impact.
9. Email qualifying PoCs for manual review. You decide whether to submit to HackerOne.

## Authorization and safety gates

Program selection is not authorization. Target-side reconnaissance runs only when the current published program policy explicitly permits automated testing and current structured scope says the asset is eligible for both submission and bounty. Missing, ambiguous, prohibited, or prior-approval-required policy blocks target requests. Asset-specific restrictions are also enforced.

The current reconnaissance engine is bounded: one HTTPS posture observation and a non-mutating CORS OPTIONS check per selected asset, plus limited same-origin HTML/JavaScript/OpenAPI document retrieval. Discovered API routes are inventory only; they are not automatically requested or fuzzed. No credentials, brute force, state-changing actions, destructive requests, or access to other users' data.

Class-specific proof is evidence-driven:
- Authorization: researcher-owned accounts and synthetic resources only. Cross-account proof requires two distinct researcher-owned test accounts.
- SSRF: a researcher-controlled callback endpoint and unique correlation token only; no internal-network, loopback, metadata-service, or third-party data access.
- Injection: controlled fixtures and benign canaries; no command execution, destructive payloads, or data extraction.
- XSS: inert researcher-controlled canaries in a controlled browser context; reflection alone is not execution.
- Business logic: sandbox/test workflows and synthetic value only.
- Authentication/session: researcher-owned accounts and sessions only.

The read-only API exposure validator compares an unauthenticated request with the owner's request for one researcher-owned private synthetic resource. It is capped at four GET requests, follows no redirects, retains no response bodies, and rechecks current policy and structured scope before traffic. Run it with: python -m hunter350 --validate-auth-plan /private/path/auth-plan.json. The plan must name a researcher-owned private synthetic resource, exact scope reference, and an environment-variable name for the owner's token. Never put the token in the plan file.

Authorization uses the separate two-researcher-account synthetic-resource validator. File-handling, SSRF, injection, XSS, and business-logic findings still need their dedicated approved file workflow, researcher callback service, controlled browser/fixture, or sandbox adapter. Their evidence gates are implemented, but they are not falsely represented as automated live exploit validators. Hunter350 does not claim to autonomously prove every vulnerability class. Gemini recommendations are hypotheses, never proof.

## Research memory and cooldown

Cross-run memory stores minimal program and finding fingerprints, run summaries, and duplicate-review counts. It must not store credentials, response bodies, personal data, or private PoCs. The default program cooldown is 24 hours and can be adjusted with the repository variable `HUNTER350_PROGRAM_COOLDOWN_HOURS` (1–168). If every discovered program is inside cooldown, the run stops without contacting a target.

## Required repository variable

- `HUNTER350_AUTOMATION_APPROVED=true`: enables scheduled program discovery and the policy-gated reconnaissance workflow. It does not override program policy, asset scope, or prior-approval requirements.
- `HUNTER350_PROGRAM_COOLDOWN_HOURS`: optional; defaults to 24.

Existing secrets:
- `HACKERONE_USERNAME`
- `HACKERONE_API_TOKEN`
- `SMTP_HOST`
- `SMTP_PORT`
- `SMTP_USER`
- `SMTP_APP_PASSWORD`
- `GEMINI_API_KEY`

No second HackerOne account, second KYC identity, or second API key is required for program discovery and triage. Two researcher-owned test accounts are needed only if you want to establish cross-account authorization impact.

## Evidence package

Use a reviewed, sanitized evidence package with:

    python -m hunter350 --evidence-package /private/path/evidence-package.json

The pipeline rejects incomplete class proof, checks the impact gate, marks possible duplicates for human review rather than automatically discarding them, and builds chains only from independently validated findings with reproduced dependencies and demonstrated combined impact. Email output redacts common credentials and strips URL query values. Do not include real-user data or secrets in evidence packages.

## Manual-only submission

Hunter350 has no automatic HackerOne submission action. Every PoC email is sent to Ineed2pnaga@gmail.com for your review. The recipient is fixed in the mail sender; no HackerOne submission endpoint is used. Reconfirm current policy and scope, reproduce the PoC, compare possible duplicates, and submit manually only if the evidence supports it.


## Scheduled live validation coordinator

The six-hour hunt can now dispatch up to five explicitly configured live validation plans after recon and Gemini triage. Add a GitHub Actions secret named `HUNTER350_VALIDATION_BATCH_JSON` containing a JSON object with a `plans` array. Keep actual account tokens in separate GitHub Actions secrets; each plan refers to token environment-variable names, never token values.

Example shape (replace every placeholder with a researcher-owned synthetic resource and a current structured-scope reference):

    {
      "plans": [
        {
          "type": "api_exposure",
          "plan": {
            "program_handle": "your-program",
            "scope_reference": "exact-current-scope-reference",
            "target_url": "https://in-scope.example/api/private/{{resource_id}}",
            "resource_id": "your-synthetic-resource-id",
            "expected_synthetic_marker": "unique-marker-12345",
            "owner_token_env": "H350_OWNER_TOKEN",
            "researcher_owns_resource": true,
            "resource_requires_auth": true
          }
        },
        {
          "type": "authorization",
          "plan": {
            "program_handle": "your-program",
            "scope_url": "https://hackerone.com/your-program",
            "scope_reference": "exact-current-scope-reference",
            "target_url": "https://in-scope.example/api/items/{{resource_id_b}}",
            "resource_id_b": "synthetic-resource-owned-by-account-b",
            "expected_synthetic_marker": "unique-marker-67890",
            "account_a_token_env": "H350_ACCOUNT_A_TOKEN",
            "account_b_token_env": "H350_ACCOUNT_B_TOKEN",
            "accounts_are_distinct_researcher_owned": true
          }
        }
      ]
    }

Configure the referenced token environment variables as GitHub Actions secrets too. The coordinator caps each batch at five plans, accepts only the two implemented validator types, deletes its temporary plan files, and reports exception types without printing exception messages. Each validator independently fetches the current program policy and structured scope before contacting the target. Only reproducible evidence that passes the existing impact and class-proof gates can generate a PoC email.

The batch is optional: without the secret, scheduled hunting still performs discovery, bounded reconnaissance, and hypothesis triage, but does not run live validation plans. The coordinator does not infer resource IDs, create accounts, or turn Gemini suggestions into test payloads. SSRF, injection, XSS, file-handling, and business-logic live validators are not implemented yet and are rejected by the coordinator rather than falsely reported as tested. No HackerOne submission is made.


### One-shot SSRF callback validation

The scheduled validation batch accepts a third type, `ssrf`. It requires a public HTTPS callback service that you own, with two endpoints on the same origin:

- Callback endpoint template, for example `https://YOUR-CALLBACK.example/hit/{{token}}`, which records the exact token when requested.
- Verifier endpoint template, for example `https://YOUR-CALLBACK.example/events/{{token}}`, returning JSON in the form `{"events":[{"token":"the-exact-token"}]}`.

Add a plan entry to `HUNTER350_VALIDATION_BATCH_JSON`:

    {
      "type": "ssrf",
      "plan": {
        "program_handle": "your-program",
        "scope_reference": "exact-current-scope-reference",
        "target_url": "https://in-scope.example/fetch?url={{callback_url}}",
        "callback_url_template": "https://YOUR-CALLBACK.example/hit/{{token}}",
        "verifier_url_template": "https://YOUR-CALLBACK.example/events/{{token}}",
        "researcher_owns_callback_endpoint": true
      }
    }

Replace every example with a real endpoint and exact structured-scope reference. The service must resolve only to public IP addresses. The validator makes exactly one GET to the in-scope target, follows no redirects, polls the same-origin verifier at most three times, and only confirms SSRF when the exact unpredictable token is observed. No token is included in the PoC. A missing callback is not evidence that the target is safe. Program policy and structured scope are rechecked immediately before the target request.

The callback service is not supplied or hosted by Hunter350; the researcher must deploy and operate it. Do not use a public third-party callback provider.
