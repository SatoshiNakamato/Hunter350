# Hunter350 autonomous research operating model

## Autonomous program queue

1. Discover public HackerOne programs with open submissions and bounty offers.
2. Rank eligible programs using persistent attempt history: never-attempted programs first, then the oldest attempted programs. Policy skips and interrupted attempts are recorded before processing, so they advance the queue across worker restarts.
3. Process up to five eligible programs per worker cycle by default (HUNTER350_MAX_PROGRAMS_PER_CYCLE, range 1–10). After a completed bounded investigation with no reportable finding, a program receives a temporary recheck window (HUNTER350_CLEAN_RECHECK_HOURS, default 24; range 1–168). The worker immediately continues to the next program; it does not claim the target is vulnerability-free. Interrupted runs, policy skips, incomplete scope pagination, failed AI triage, and evidence-gate errors are not placed in the clean-result cooldown. Findings are never suppressed by this cooldown. Transient failures record retry metadata, while each new attempt re-discovers current policy and structured scope.
4. Re-fetch current structured scope and enforce submission/bounty eligibility plus asset-specific restrictions.
5. Require explicit program-level automated-testing permission for active validation. Scanner-rate limits alone authorize reconnaissance only. An asset instruction can narrow, never broaden, program permission.
6. Perform bounded reconnaissance, map same-origin HTML, JavaScript and OpenAPI routes, identify form methods and file-upload surfaces, and extract privacy-minimal static JavaScript signals.
7. Run a restricted command-line toolkit inside the worker container for DNS and TLS metadata, using fixed `dig` and `openssl s_client` commands with no shell and no AI-generated commands.
8. Launch a headless Chromium browser to render up to two discovered scoped pages per program. The browser inventories rendered routes, forms, input names/types, XHR/fetch endpoints and console-error hashes. It does not submit forms or allow write methods.
9. Send sanitized inventory, browser-discovered endpoints and redacted code indicators to Gemini/Groq for vulnerability hypotheses and remediation guidance.
10. Automatically dispatch supported bounded validators; no per-program validation-plan JSON or HUNTER350_VALIDATION_BATCH_JSON is used or required.
11. Revalidate evidence independently. Only findings that pass scope, policy, reproducibility, researcher-controlled-data, class-proof and demonstrated-impact gates can generate a PoC email.
11a. Revalidate up to eight distinct chain components per program by default (HUNTER350_MAX_CHAIN_ENDPOINTS, range 1–12); if the candidate inventory exceeds the bounded budget or a component check errors, record partial coverage rather than claiming the chain pass is complete.\n12. When bounded validation and available chain checks finish without reportable evidence, record `NO_REPORTABLE_FINDING`, persist coverage completeness and the next review time, then continue to the next due program automatically. The status means no finding was proven by that pass, not that the platform is bug-free. Hunter350 never submits reports to HackerOne.

## Automated validation coverage

The worker can automatically perform:
- CORS preflight observations using a reserved .invalid origin.
- Reflected-input canaries on observed query parameters. Reflection is not XSS proof.
- A single SQL syntax-error quote canary. No extraction, writes, time delays or stacked queries.
- An inert server-side template arithmetic canary. No file, environment, object or command access.
- Open-redirect canaries to a reserved .invalid host; redirects are not followed.
- Read-only GraphQL __typename queries; no mutations or broad introspection.
- Researcher-owned synthetic authentication/authorization/API exposure checks when the global synthetic resource and account environment variables are configured.
- One-shot SSRF callback validation when the researcher-owned public HTTPS callback and verifier environment variables are configured.
- An end-to-end SSRF-through-in-scope-open-redirect chain when both in-scope components are discovered and the owned callback service is configured. It requires two independent unique callback-token matches before the evidence gate marks it reproducible.

Recon inventories OpenAPI methods and HTML form methods. Generic GET canaries are not sent to known write-only routes; the GraphQL adapter is the exception and sends only its read-only query.

## Browser and terminal isolation

The terminal runs inside the worker's own Linux container. It is not an unrestricted shell exposed to AI-generated commands: only fixed DNS and TLS commands are accepted, with bounded time/output, no shell, and public-IP checks. Chromium runs headless in the same container with a fresh anonymous context per program. Requests are intercepted and limited to HTTPS, safe methods, current structured scope, and pinned public DNS addresses. Out-of-scope hosts, private/loopback/link-local destinations, downloads, WebSockets, service workers, and write methods are blocked. Form values, cookies, local storage values, response bodies and page contents are not persisted. The browser does not log in or submit forms.

No separate user-managed sandbox workflow is required for ordinary browsing and reconnaissance. Controlled test fixtures are still necessary when a vulnerability class requires test identities, records, uploads, transactions or callback verification. Those fixtures are test data/resources, not a separate Hunter350 workflow.

## What is not universally automated

A public bounty program does not provide a universal sandbox or test account. The browser and terminal expand live-target coverage, but do not remove the need for class-specific proof. The following require controlled test identities/resources or a specialized proof engine before Hunter350 can prove them safely:
- Business-logic state transitions and payment/transaction workflows.
- File upload, processing, and retrieval boundary failures.
- Browser-executed XSS proof in a controlled browser context.
- Deep SQL/NoSQL/command injection proof beyond inert canaries.
- Arbitrary multi-class chains such as authorization+business logic or injection+privilege escalation.

These are not marked as proven. The worker still runs supported component checks and stores hypotheses, but it does not invent accounts, file IDs, transaction values, test endpoints, or manual plans. The SSRF/open-redirect chain is the current executable end-to-end chain adapter. It uses two independently tokenized target requests and requires both callback events; the PoC includes both scoped components and explicit dependency evidence. Other severity combinations remain hypotheses until a safe class-specific chain executor and combined-impact evidence exist.

## Authorization and safety

Program selection is not authorization. Current program policy must explicitly permit automated testing. Current structured scope must confirm both bounty and submission eligibility. Asset-specific explicit bans, prior-approval requirements, and scanner-only limits narrow or block affected checks. Ambiguous program policy blocks active checks; asset notes that do not express a testing restriction inherit the program permission. Asset instructions never override a stricter program policy.

Requests are bounded, rate-limited, HTTPS-only, and non-destructive. Generic probes do not send credentials or follow redirects. No brute force, real-user data access, private-network/metadata probing, persistence, exfiltration, state-changing business actions, or direct report submission is performed. Researcher-owned tokens are used only by the corresponding synthetic fixture validators.

AI output is untrusted hypothesis data. It cannot authorize targets, choose arbitrary URLs, or establish proof.

## Required configuration

Required repository/service variables:
- HUNTER350_AUTOMATION_APPROVED=true
- HUNTER350_RESEARCH_STATE=/data/research.json for the Northflank worker with /data mounted.
- HackerOne API credentials: HACKERONE_USERNAME, HACKERONE_API_TOKEN.
- SMTP: SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_APP_PASSWORD.

Optional queue controls:
- HUNTER350_MAX_PROGRAMS_PER_CYCLE (default 5, max 10).
- HUNTER350_WORKER_INTERVAL_SECONDS (default 60, range 60–86400).
- HUNTER350_MAX_ASSETS, HUNTER350_MAX_LIVE_CHECKS, HUNTER350_REQUEST_DELAY.
- HUNTER350_BROWSER_ENABLED (default true) and HUNTER350_BROWSER_MAX_PAGES (default 2, max 2).

Optional researcher-owned authorization fixture:
- H350_SYNTHETIC_RESOURCE_ID
- H350_SYNTHETIC_MARKER
- H350_AUTH_TARGET_TEMPLATE
- Either H350_OWNER_TOKEN or both H350_ACCOUNT_A_TOKEN and H350_ACCOUNT_B_TOKEN.

Optional researcher-owned SSRF callback fixture:
- H350_SSRF_CALLBACK_URL_TEMPLATE
- H350_SSRF_VERIFIER_URL_TEMPLATE

The callback and verifier must share one HTTPS origin that resolves only to public IP addresses. No callback provider or test resource is supplied by Hunter350. Tokens stay in service secrets, never in code or plan files.

There is no HUNTER350_VALIDATION_BATCH_JSON setting and no per-program validation-plan workflow.

## Evidence and email

Only impact-validated PoCs are emailed to Ineed2pnaga@gmail.com. Email includes root cause, demonstrated impact, reproduction steps, remediation, regression-test guidance, and redacted evidence. Hypotheses and posture observations are not emailed as validated findings. Possible duplicate fingerprints are flagged for review, not automatically discarded.

No HackerOne submission endpoint or automatic submission action exists. The researcher reviews and submits reports manually.

## Verification

Run the complete offline suite:

    python -m compileall -q hunter350 tests
    python -m unittest discover -s tests -v

GitHub Actions runs the same compile and unit-test checks on pushes and pull requests. CI proves code behavior under mocks/fixtures, not that any live bounty target contains a vulnerability. Confirm the deployed Northflank image/commit in its worker logs before assuming the latest code is running.
