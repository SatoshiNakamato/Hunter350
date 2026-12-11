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
