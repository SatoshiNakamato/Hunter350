# Hunter350 autonomous research operating model

## Autonomous program queue

1. Load enabled operator-supplied program folders from `programs/<program_id>/`.
2. Rank eligible programs using persistent attempt history: never-attempted programs first, then the oldest attempted programs. Policy skips and interrupted attempts are recorded before processing, so they advance the queue across worker restarts.
3. Keep every eligible program in the fair rotating queue. A clean result is retained as research history only; it never suppresses or delays another research pass. Scope pagination resumes until every currently eligible in-scope asset has been inventoried, and retained leads remain available for later correlation and chain research. Transient failures record retry metadata, while each new attempt re-reads the local policy and structured scope files.
4. Re-read the manually supplied policy and structured scope files before target-facing work; enforce asset eligibility and asset-specific restrictions.
5. Require explicit program-level automated-testing permission for active validation. Scanner-rate limits alone authorize reconnaissance only. An asset instruction can narrow, never broaden, program permission.
6. Perform bounded reconnaissance, map same-origin HTML, JavaScript and OpenAPI routes, identify form methods and file-upload surfaces, and extract privacy-minimal static JavaScript signals.
7. Run a restricted command-line toolkit inside the worker container for DNS and TLS metadata, using fixed `dig` and `openssl s_client` commands with no shell and no AI-generated commands.
8. Launch a headless Chromium browser to render up to ten discovered scoped pages per program. The browser inventories rendered routes, forms, input names/types, XHR/fetch endpoints and console-error hashes. It does not submit forms or allow write methods.
9. Send sanitized inventory, browser-discovered endpoints and redacted code indicators to the FreePI provider for vulnerability hypotheses and remediation guidance. Legacy provider names (Groq, Gemini, Lebrel) are safely redirected to FreePI.
10. Automatically dispatch supported bounded validators; no per-program validation-plan JSON or HUNTER350_VALIDATION_BATCH_JSON is used or required.
11. Revalidate evidence independently. Only findings that pass scope, policy, reproducibility, researcher-controlled-data, class-proof and demonstrated-impact gates can generate a PoC email.
12. Record `NO_REPORTABLE_FINDING` only as a current research disposition, never as a permanent or time-based exclusion. Continue the fair queue while retaining all unresolved leads and chain hypotheses for further research. The status means no finding was proven by that pass, not that the platform is bug-free. Hunter350 has no bounty-platform integration and never submits reports automatically.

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

Requests remain HTTPS-only and non-destructive, and obey the program's current authorization, rate limits, and testing restrictions. Hunter350 must not impose an arbitrary asset or chain-component ceiling that causes eligible in-scope work to be silently abandoned. Generic probes do not send credentials or follow redirects. No brute force, real-user data access, private-network/metadata probing, persistence, exfiltration, state-changing business actions, or direct report submission is performed. Researcher-owned tokens are used only by the corresponding synthetic fixture validators.

AI output is untrusted hypothesis data. It cannot authorize targets, choose arbitrary URLs, or establish proof.

## Required configuration

Required repository/service variables:
- HUNTER350_RESEARCH_STATE=/data/research.json for the Northflank worker with /data mounted.
- SMTP: SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_APP_PASSWORD.
- No bounty-platform credentials or API integrations are used. Program inputs are stored under `programs/<program_id>/` as `program.json`, `policy.md`, and `scope.json`.

Runtime throughput and recovery settings (all work cursors are resumable; per-cycle page sizes are not permanent coverage ceilings):
- `HUNTER350_WORKER_INTERVAL_SECONDS` controls the idle interval between cycles (default 60 seconds; bounded to 30–300 seconds).
- `HUNTER350_MAX_ASSETS` (default 100 per program pass) and `HUNTER350_MAX_LIVE_CHECKS` (default 100 per pass) control resumable batches, not total research coverage.
- `HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE` (default 250) controls a resumable Nuclei batch.
- `HUNTER350_BROWSER_ENABLED` (default true) and `HUNTER350_BROWSER_MAX_PAGES` (default 10) control resumable browser batches.
- `HUNTER350_REQUEST_DELAY` (default 0.1 seconds, bounded to 0.1–60 seconds) is combined with the program's published request-rate policy.
- `HUNTER350_QUOTA_MAX_BACKOFF_SECONDS` (default 86400, bounded to 60–172800 seconds) caps exponential retry delay only when a quota failure escapes the full research cycle. Provider-specific cooldowns remain isolated in the AI provider router.

Optional researcher-owned authorization fixture:
- H350_SYNTHETIC_RESOURCE_ID
- H350_SYNTHETIC_MARKER
- H350_AUTH_TARGET_TEMPLATE
- Either H350_OWNER_TOKEN or both H350_ACCOUNT_A_TOKEN and H350_ACCOUNT_B_TOKEN.

### OAuth-only two-account enrollment (Northflank, no terminal)

Programs whose researcher accounts authenticate only via OAuth (GitHub,
Google, or Microsoft — no password exists for them) enroll browser
sessions instead of username/password credentials. Hunter350 never
automates OAuth sign-in, MFA, or CAPTCHA, never asks for provider
passwords, and never accepts cookies/tokens via chat, email, GitHub, or
logs. Sessions are stored only in the encrypted account vault
(`HUNTER350_ACCOUNT_VAULT_KEY` required) after server-side identity
verification, and expired/invalid/unverified sessions fail closed and
never enter the authorization-testing pipeline.

Operator workflow (Northflank UI):

1. In your own browser, sign in to account A through its OAuth provider
   (complete any MFA yourself). Export that signed-in browser session's
   Playwright-format storage-state JSON (the headed enrollment capture
   on your own machine, `--enroll-sso`, produces the same format).
   Repeat for account B with the second, distinct account.
2. Northflank → Secrets: add each JSON as a **secret file** and note the
   in-container mount paths. Set environment variables:
   `H350_SSO_ENROLL_FILE_A=<path-to-A-file>` and
   `H350_SSO_ENROLL_FILE_B=<path-to-B-file>`.
3. Set `H350_SSO_DOMAINS` (comma-separated, e.g. `hcaptcha.com`) if the
   program URL does not already derive the dashboard domain.
4. Restart/redeploy the worker. Startup imports both secret files into
   the encrypted vault and server-verifies each identity. If no
   `H350_SSO_IDENTITY_URL` is configured yet, the startup log prints a
   candidate endpoint that returned an authenticated identity for the
   mounted file — set `H350_SSO_IDENTITY_URL` to that HTTPS URL and
   restart again so verification can complete.
5. Confirm the `SSO @<handle>:` startup line reports
   `verified_ready=True` for both slots. Any incomplete step is named
   exactly in `missing_steps` in the same line (missing file, expired
   session, unconfigured endpoint, or non-distinct identities). To
   refresh an expired session, sign in again, re-export, replace that
   slot's secret file, and restart.

Environment variables:
- `H350_SSO_ENROLL_FILE_A` / `H350_SSO_ENROLL_FILE_B` — secret-file paths.
- `H350_SSO_IDENTITY_URL` — comma-separated HTTPS identity endpoint(s)
  confirmed to return the authenticated account identity.
- `H350_SSO_EXPECTED_IDENTITY_A` / `_B` — optional expected account
  identities (fingerprints bind slots; mismatches fail closed).
- `H350_SSO_DOMAINS` — optional explicit session domain allowlist.

Optional researcher-owned SSRF callback fixture:
- H350_SSRF_CALLBACK_URL_TEMPLATE
- H350_SSRF_VERIFIER_URL_TEMPLATE

The callback and verifier must share one HTTPS origin that resolves only to public IP addresses. No callback provider or test resource is supplied by Hunter350. Tokens stay in service secrets, never in code or plan files.

There is no HUNTER350_VALIDATION_BATCH_JSON setting and no per-program validation-plan workflow.

## Evidence and email

Only impact-validated PoCs are emailed to Ineed2pnaga@gmail.com. Email includes root cause, demonstrated impact, reproduction steps, remediation, regression-test guidance, and redacted evidence. Hypotheses and posture observations are not emailed as validated findings. Possible duplicate fingerprints are flagged for review, not automatically discarded.

No bounty-platform submission endpoint or automatic submission action exists. The researcher reviews and submits reports manually.

## Verification

Run the complete offline suite:

    python -m compileall -q hunter350 tests
    python -m unittest discover -s tests -v

GitHub Actions runs the same compile and unit-test checks on pushes and pull requests. CI proves code behavior under mocks/fixtures, not that any live bounty target contains a vulnerability. Confirm the deployed Northflank image/commit in its worker logs before assuming the latest code is running.


## Advanced research playbooks

These playbooks are methodology guidance, not permission to perform a test. Re-read the selected program's current policy and scope first. The paywall playbook is methodology only; no automated subscription/account-lifecycle validator is claimed. JavaScript credential-family detection is passive static analysis only and does not confirm that a key is live or establish customer-data impact.

### Entitlement and paywall enforcement

Treat a UI-only paywall as a hypothesis: hiding a button does not itself prove an authorization flaw. With program permission and researcher-controlled accounts/workspaces only, compare the same feature across free, paid/trial, downgraded, expired-trial, and workspace-membership states.

1. **Direct API authorization:** identify the feature request from an account and application flow you are authorized to use. Replay only against your own test tenant and test records. Verify the server-side response and resulting state, not just whether the UI exposes a control.
2. **Plan quotas:** use controlled test resources to test configured boundaries (for example, seats, projects, exports). Check whether the server enforces limits on create, update, and export operations. Stay within documented test limits; do not create billable usage or disrupt shared workspaces.
3. **Downgrade:** exercise a paid-to-free transition on a researcher-owned subscription/account. Verify that premium operations are denied after the downgrade and that existing data is handled as documented.
4. **Trial expiry:** use a test trial or an owner-controlled fixture with a known expiry. Verify that server-side entitlement checks stop granting trial-only operations after expiry; do not manipulate production billing or clocks.
5. **Workspace membership:** use two researcher-controlled identities and a workspace created for the test. Verify that leaving/removal revokes inherited entitlements and access to workspace-owned resources, invitations, exports, and shared links as documented.

Evidence should include the test identities' plan/membership states, timestamps, sanitized request/response status and relevant entitlement fields, plus a harmless synthetic object showing the access boundary. Demonstrate unauthorized access only to researcher-created test data. Never inspect another customer's records, consume another customer's quota, or retain sensitive response bodies. A report should explain the business consequence (such as unauthorized premium functionality or quota bypass) and the exact server-side control that failed.

### Live credentials embedded in public JavaScript

Static JavaScript review may identify strings that resemble API keys, tokens, or other credentials. A client-visible identifier is not automatically a secret: classify the provider, credential type, intended client-side use, privilege, environment, and documented restrictions before claiming exposure.

- Record the public script URL, version/hash, minimal redacted code location, and credential fingerprint (for example, a short prefix/suffix or hash); never publish or email the full secret.
- Determine whether the value is explicitly designed for public/browser use (such as a restricted publishable key) or is a server-side secret. Check vendor documentation and owner-provided context where available.
- Never send the exposed credential to a third-party provider API. Seek owner/vendor confirmation of its status and privileges. If a controlled test is needed, use a synthetic tenant/project and credentials explicitly issued for that test; do not use the leaked production credential.
- If the credential is confirmed live, report its likely privilege and exposure path, request owner/vendor confirmation or rotation, and preserve only redacted evidence. Do not use a leaked credential to access customer data to make the report appear more severe.
- Demonstrate downstream impact with an owner-controlled synthetic project and credentials issued for that test, or with written owner/vendor confirmation. Never use the exposed production credential against a third-party provider. If no safe proof path exists, report the credential exposure as an unverified lead with clear limitations rather than claiming customer-data compromise.

A finding is reportable only when the program's rules permit the validation performed and evidence supports the claimed impact. "Do not stop at a safe read check" is not authorization to access real customer data: use a controlled synthetic tenant or stop at the strongest permitted proof and disclose the remaining uncertainty.


Credential triage safety defaults:
- Static JavaScript credential classification stores only a SHA-256 fingerprint and a redacted indicator.
- Live credential validation is disabled by default. If an operator deliberately enables it, it additionally requires an explicit synthetic-fixture acknowledgement and an exact HTTPS endpoint allowlist containing only researcher-owned synthetic data; the caller still rechecks current scope and policy.
- Response bodies are never read or retained, and credentials are never sent to third-party provider APIs. If no authorized synthetic proof path exists, retain the credential as a lead and seek owner/vendor confirmation rather than accessing customer data.
