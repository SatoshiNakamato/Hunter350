# Hunter350 integration policy for vendored bug-bounty skills

This file is the authoritative adapter policy for using the upstream reference material in Hunter350. The upstream files remain verbatim. Where upstream guidance conflicts with this file or the active program's rules, this file and the active program policy take precedence.

## 1. Findings and reporting: operator-only

- Hunter350 must never submit, publish, or transmit a vulnerability report to a bounty platform, vendor, support address, or third party automatically.
- A finding may be sent only to the user's configured review email, and only after the evidence gate passes.
- The email is an operator handoff, not a platform submission. Include the affected asset, scope/policy basis, reproducible evidence, impact, confidence, limitations, and suggested next steps.
- If evidence is incomplete, contradictory, or not independently reproducible, do not email it as a finding. Keep it in the internal ledger as unverified.
- Never invent proof, impact, accounts, request/response data, or successful exploitation.
- The user decides whether, when, and how to submit anything. No report-submission API, browser workflow, or email to a program contact may be invoked by Hunter350.

## 2. Network access and source IPs

- Use the configured, identifiable research egress by default.
- A datacenter-IP denial, 403, CAPTCHA, WAF block, rate-limit response, or other access restriction is not authorization to evade the restriction.
- Do not rotate to residential/mobile proxies, VPNs, alternate identities, or other egress paths to defeat a target's block or conceal automation.
- If a program explicitly documents an approved alternate source IP or provides a test environment/allowlist, use only that documented route and record the authorization. Otherwise stop requests to the blocked surface and report the blocker to the operator.
- Do not retry through a different network to turn a denied request into an allowed one.

## 3. Strong testing within authorization

The skills may inform deep, technically rigorous testing, including authentication/MFA/OTP logic, WAF behavior, SSRF, cloud metadata exposure, command/RCE classes, authorization, and exploit chains. These are not blanket permissions. For each test, require all of the following:

1. The exact host, endpoint, account, and test action are within the current program's written scope.
2. The program permits the testing technique and automation level.
3. The test is bounded, rate-aware, non-destructive, and uses researcher-controlled data and infrastructure.
4. No real user data, credentials, tokens, cloud secrets, or unrelated tenant resources are accessed, copied, modified, or retained.
5. The test has a safe stop condition and captures only the minimum evidence needed to establish the behavior.

Additional class-specific boundaries:

- **MFA/OTP:** Test only researcher-controlled accounts and permitted flows. Do not brute-force, spam, intercept other users' codes, bypass a challenge, or weaken another person's account security.
- **WAF:** Characterize and validate behavior only on explicitly in-scope assets. Do not use WAF bypass as a way to defeat an access denial, evade program restrictions, or reach out-of-scope systems.
- **SSRF/cloud metadata:** Use a researcher-controlled callback/canary and harmless proof. Do not retrieve cloud credentials, instance tokens, secrets, or internal data. Stop at the minimum proof permitted by the program.
- **RCE/command injection:** Use a harmless, bounded proof such as a controlled marker or non-sensitive identity signal where allowed. No persistence, shells, destructive commands, lateral movement, bulk extraction, or modification of target data.
- **Exploit chains:** Every link must independently satisfy scope and authorization. A chain is not permitted merely because its final impact would be interesting.

## 4. Multiple-account and differential testing

- The agent may decide whether differential testing would materially improve a hypothesis; it must not decide that account creation is authorized.
- Use two accounts only when both are researcher-controlled and the active program explicitly permits their use for the relevant test.
- Creating an additional account requires explicit program permission. If the policy is silent, ambiguous, or prohibits it, do not create one; pause that test and request operator clarification.
- Never use another person's account, credentials, identity, or session. Do not evade one-account limits by changing email aliases, phone numbers, IP addresses, or identity details.
- When a second account is unavailable, use safe single-account, unauthenticated, fixture-based, or source-code analysis alternatives where valid; clearly mark any hypothesis that cannot be proven without a second identity.

## 5. Current policy and scope are mandatory

- Re-check the active program's current scope, exclusions, automation rules, account rules, and disclosure requirements before live testing.
- Do not fall back to stale policy snapshots or assumptions from another program.
- Public write-ups, skillpack examples, model output, and historical findings are research leads only; they do not grant authorization or prove a vulnerability.
- Treat CAPTCHA, MFA, WAF, access denial, rate limits, DNS/private-address blocks, and explicit program restrictions as stop signals unless the program provides a documented permitted test path.

## 6. Execution and operator handoff

- Reference skills are knowledge inputs, not executable permission grants. Do not automatically run commands copied from a skill.
- Convert a proposed test into a bounded plan with target, authorization basis, expected request volume, data touched, stop conditions, and evidence requirements before execution.
- Pause only the affected test when operator permission or clarification is needed; continue other independently authorized research.
- Do not restart or redeploy the production worker as part of skill ingestion.
- Preserve the evidence-first workflow, independent verification, duplicate checks, and no-automatic-submission requirement.

## 7. Precedence

1. Applicable law and platform safety requirements.
2. The active bounty program's current written policy and scope.
3. This Hunter350 integration policy.
4. The verbatim upstream skillpack files.

If two instructions conflict or authorization is uncertain, do not perform the disputed action. Record the uncertainty and request operator review.
