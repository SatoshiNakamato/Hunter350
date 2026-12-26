# Recon-First Research and Authentication-Control Testing

This playbook turns two operating principles into repeatable Hunter350 research guidance:

1. **Map the application before testing it.** Commodity scanners make common checks inexpensive; understanding the product's workflows, trust boundaries, and exposed attack surface helps identify meaningful, non-duplicate hypotheses.
2. **Evaluate the control, not just the presence of a rate limit.** A login or one-time-code endpoint may have a limiter while related request paths, counter keys, reset behavior, or state transitions leave a weakness. Testing must remain low-volume and within the program's written rules.

## 1. Reconnaissance before vulnerability testing

Build and maintain an application map before launching broad checks.

### Map the product

- Identify the product's major user roles, account types, tenants, and administrative surfaces.
- Walk the normal user journeys: registration, login, recovery, invitations, team membership, billing, API-key creation, integrations, and account deletion where those features exist.
- Record the relevant hosts, applications, API versions, GraphQL endpoints, mobile/API surfaces, and third-party integrations that are explicitly in scope.
- Inventory endpoints and operations with their HTTP methods, authentication requirements, input fields, response types, and observed state changes.
- Identify trust boundaries: anonymous-to-authenticated, user-to-organization, member-to-admin, tenant-to-tenant, browser-to-API, and application-to-integration.
- Note which identifiers are user-controlled and which are server-issued. Track object ownership and authorization decisions separately from mere identifier unpredictability.
- Build a workflow and role matrix. For each action, record who can perform it, on whose resources, and under what state or invitation conditions.
- Preserve evidence of where each observation came from: in-scope URL, timestamp, account role, request/response reference, and whether the behavior was directly observed or only inferred.

### Turn the map into a research plan

For each feature, write down:

- **Expected behavior:** what the product should permit or deny.
- **Security boundary:** which identity, role, tenant, object, or state transition is being protected.
- **Hypothesis:** one specific way that boundary might fail.
- **Safe validation:** the smallest authorized check that can distinguish the hypothesis from normal behavior.
- **Evidence needed:** the observable security impact and the minimum reproducible proof.
- **Duplicate check:** whether the same root cause, endpoint family, or impact is already known from program disclosures, advisories, or prior research.

Prioritize workflows and boundary crossings over running the same generic scanner checks against every URL. A scanner result is a lead, not proof. Do not infer a vulnerability from a banner, status code, public PoC, or unverified third-party write-up.

## 2. Rate-limit and one-time-code control assessment

A generic finding titled "no rate limit on login" is often insufficient. The security question is whether the complete authentication flow enforces an effective, consistent attempt budget and invalidates challenges correctly.

Short codes have small search spaces (for example, four- or six-digit codes). That fact makes robust server-side controls important; it does **not** authorize enumerating codes or attempting account access. Validate controls with a program-approved test account and a deliberately small number of attempts.

### Map the control model

For the relevant login, recovery, email/SMS verification, and MFA flows, document:

- What is counted: requests, credential attempts, code verifications, challenges, accounts, sessions, devices, IPs, or some combination.
- Where counters and challenge state appear to live: edge gateway, application, identity provider, or a downstream service.
- Whether failed attempts, successful authentication, new sessions, new challenges, resend operations, or account changes affect the budget.
- Whether the challenge is single-use, expires as expected, and is invalidated after success, expiry, or the documented failure threshold.
- Whether the same logical action is reachable through alternate in-scope interfaces, such as REST and GraphQL, web and mobile APIs, or versioned endpoints.
- Whether responses reveal useful distinctions between invalid, expired, consumed, locked, and unknown challenges.
- Whether limits are applied consistently across the account and challenge, rather than relying only on a caller-controlled header or a single network identifier.

### Common failure classes to consider

Treat these as **test hypotheses**, not instructions to evade a production control:

1. **Counter reset or inconsistent state:** a successful event or a new challenge may unexpectedly reset failures associated with the same protected action. Check the documented state transitions with a small, controlled sequence.
2. **Request-count versus operation-count mismatch:** an endpoint may accept multiple logical credentials or operations in one payload while accounting for only one HTTP request. Inspect the schema and verify that the server enforces per-operation limits; do not submit bulk guesses.
3. **Non-atomic concurrent accounting:** simultaneous attempts may be evaluated against stale counter state. Only assess concurrency if the program explicitly permits it; use a tiny, bounded test and stop immediately if the control is behaving unexpectedly.
4. **GraphQL or alternate-route inconsistency:** aliases, batched operations, REST routes, or mobile endpoints may reach a different resolver or limiter. Compare authorization and throttling policy at the schema/route level, without using aliases or batches to generate high-volume attempts.
5. **Identifier or keying gaps:** a limit may be keyed only to an IP, session, or client-supplied value while the protected account/challenge remains unbounded. Determine the intended security principal and validate only with approved test identities and low-volume checks.

### Safe validation procedure

1. Read the current program policy and confirm that authentication, MFA, recovery, and rate-limit testing are permitted. If the policy is silent or restrictive, ask the program before testing.
2. Use only accounts and inboxes you control and are authorized to test. Never target another person's account, enumerate real users, or test administrator accounts without explicit written authorization.
3. Establish a baseline with one normal successful flow and one invalid attempt. Record the response and any visible retry/lockout guidance.
4. Make only a few additional invalid attempts, spaced according to the program's rules. Stop as soon as throttling, a lockout, unexpected account impact, or any safety threshold is reached.
5. If a suspected reset or alternate-route inconsistency exists, verify it with the minimum controlled sequence needed to demonstrate the state transition. Do not attempt to defeat a working limit through high-volume guessing, proxy rotation, distributed sources, request batching, GraphQL aliases, or race floods.
6. Confirm challenge expiry, single-use behavior, and invalidation using only the test challenge and the normal documented flow.
7. Stop once the security property is demonstrated. Do not continue to prove how many attempts are possible.
8. Preserve a minimal redacted request/response pair, timestamps, test-account role, and clear impact statement. Remove codes, cookies, tokens, personal data, and other secrets from evidence.

### What makes a reportable finding

A useful report demonstrates a concrete security consequence, such as unauthorized authentication to an account the researcher controls, bypass of a required verification step, or access to a protected resource. It explains the exact control inconsistency and its impact without relying on speculative maximum-guess calculations.

A missing or weak rate limit by itself may be informational or out of scope. Follow the program's severity guidance, stop conditions, and testing restrictions. Never claim account takeover unless the authorized test actually proves the relevant authentication boundary was crossed.

## 3. Evidence and operating rules

- Scope and policy checks precede all active testing and apply to every host, endpoint, account, and test method.
- Public advisories, CVEs, write-ups, and proof-of-concept repositories are research leads only; independently validate behavior on an explicitly authorized target.
- Do not use high-volume brute force, credential stuffing, password spraying, account enumeration, denial-of-service testing, or control-evasion techniques unless the program explicitly authorizes the exact method and limits.
- Prefer a small, deterministic proof over a large scan. Stop when impact is established.
- Keep fixture evidence clearly separated from live-target evidence. A fixture pass is not a live finding.
- No automated vulnerability-report submission. Findings and proof material remain in the operator review handoff.

## 4. Research checklist

- [ ] Confirm the target, assets, accounts, and methods are explicitly in scope.
- [ ] Map roles, workflows, APIs, trust boundaries, and state transitions.
- [ ] Record observed facts separately from inferred hypotheses.
- [ ] Check known advisories and program disclosures for likely duplicates.
- [ ] Define the expected security property and minimum safe validation.
- [ ] For authentication controls, identify the protected principal, counter semantics, challenge lifecycle, and alternate in-scope routes.
- [ ] Keep testing low-volume and stop at the first meaningful proof or safety signal.
- [ ] Capture redacted, reproducible evidence and explain concrete impact.
- [ ] Mark coverage incomplete when relevant assets or hypotheses remain untested.
