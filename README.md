# Hunter-350

Hunter350 autonomously discovers public HackerOne bounty programs, processes them through persistent fair scheduling, reads current policy and structured scope, performs continuous, resumable reconnaissance and iterative vulnerability validation, and emails evidence-backed PoCs for manual review.

It never submits reports to HackerOne.

## Research philosophy

> **Stop finding bugs. Start finishing them.**  
> **Severity isn't found. It's built.**

A lead is the beginning of an investigation, not its conclusion. Hunter350 preserves promising leads, revisits them across research cycles, correlates related observations, studies public write-ups and proof-of-concept methodology, and keeps testing hypotheses until the impact is demonstrated or the lead is disproved. A first-pass signal must not be discarded merely because it does not yet establish severity.

The objective is complete, reproducible, evidence-backed impact: establish the affected boundary, preconditions, attacker capability, realistic consequence, and each link in a proposed chain. Record what was actually demonstrated separately from inferred impact. Never fabricate impact, cross an asset's current authorization boundary, expose unrelated users' data, or cause destructive service impact to make a report sound more severe.

Research remains continuous rather than one-pass. Leads retain provenance, confidence, next investigative questions, and revisit state so later discoveries, new public techniques, and researcher-added payload markers can advance earlier work. Custom payload entries are an extension point; each entry must be reviewed and validated for the intended class before a live adapter can use it.


## Offline source and mobile analysis

These are optional offline utilities, not requirements for the main web/API bug-hunting worker. They are relevant only when a bounty program explicitly includes source code or an Android/iOS app in its authorized scope; the worker does not need an APK or IPA to research web assets.

For an explicitly authorized source-code asset, mount or copy the supplied source tree into the worker's persistent volume and run:

```sh
python -m hunter350 --inspect-source /data/authorized-source
```

The offline analyzer inventories dependency manifests, redacts secret-pattern leads, and runs Python AST plus multi-language source-pattern checks. Results are unvalidated leads, not findings; inspect `sast_coverage_complete`, skipped paths, excluded directories, and unsupported file types before relying on coverage. It does not upload source code or query an advisory service.

For an authorized Android or iOS package:

```sh
python -m hunter350 --inspect-mobile /data/authorized-app.apk --asset-platform android
python -m hunter350 --inspect-mobile /data/authorized-app.ipa --asset-platform ios
```

Mobile inspection never executes the artifact or contacts the target. Android text XML manifests and iOS Info.plist metadata receive static checks; binary Android XML, native code analysis, entitlement extraction from signed binaries, and dynamic mobile testing are not represented as completed capabilities.

## Background worker

The Northflank background worker runs continuously:
- Starts a hunt immediately.
- Processes all currently due, policy-eligible programs each cycle using persistent fair scheduling: never-attempted programs first, then the oldest attempted programs. Policy skips count as attempts, so they cannot pin the queue.
- Skips programs whose policy does not authorize automation and advances to the next.
- Uses persistent state at /data/research.json when the /data volume is mounted.
- Paginates the complete eligible scope inventory across cycles with a persisted scope fingerprint and cursor; the per-cycle asset batch is a throughput budget, not a permanent 20-asset ceiling. Scope changes reset pagination safely.
- Repeats immediately after each completed cycle with a fixed one-second cooperative yield. The yield prevents a hot loop when a cycle returns quickly; it is not a per-target wait or a permanent research cap. Target request pacing is controlled separately by program policy.

Eligible programs remain in the fair rotating queue. A clean result is research history only; it never delays another pass. Scope pagination resumes across all eligible concrete in-scope assets, and unresolved leads remain available for further correlation and chain research. Wildcard entries are expanded from paginated passive Certificate Transparency issuances. Each discovered hostname is checked against the exact wildcard scope reference before it is stored or contacted. Issuance cursors and verified host inventories persist across worker runs. When the CT index returns an empty page, the worker records that the index is caught up and polls again after the provider Retry-After interval. This index covers public, unexpired certificate issuances only: hostnames without such certificates may be absent, so wildcard scope is never reported as exhaustively covered. Discovery errors and pagination gaps remain visible; no names are guessed and no out-of-scope host is contacted.

## Autonomous coverage

Current automatic checks include CORS preflight, reflected-input canaries, SQL syntax-error canaries, inert template arithmetic, open-redirect canaries, read-only GraphQL, researcher-owned synthetic authorization/authentication checks, and owned-callback SSRF. When both components are found and an owned callback is configured, the worker executes two independently tokenized, bounded SSRF-through-open-redirect callback checks. A chain is reported as reproduced only when both exact tokens are observed at the researcher-owned verifier; no internal or third-party destination is tested.

Public payload and PoC references are pinned in `resources/payloads/upstream_sources.json` and sanitized public README/report metadata is fed into research prioritization. Live canary adapters consume only the reviewed inert subset from `resources/payloads/payload_catalog.json`; raw upstream payload repositories are not blindly replayed. See [payload source and execution policy](docs/BUG_BOUNTY_WORDLIST_AND_NUCLEI.md#8-upstream-collections).

A headless Chromium browser renders up to two already-discovered in-scope pages per program. It inventories rendered links, forms, field names/types, XHR/fetch routes and console-error hashes. It blocks out-of-scope hosts, non-public DNS, downloads, WebSockets, service workers, form submissions and all write methods. A restricted worker terminal runs fixed DNS and TLS commands (dig and OpenSSL) against validated public in-scope hosts; it does not accept arbitrary AI-generated shell commands. HTML form methods and OpenAPI methods are inventoried; known write-only routes are excluded from generic GET probes. JavaScript static indicators are analyzed with redacted source context.

The worker emits a per-class capability inventory at startup and in the read-only status snapshot. It distinguishes live-target signal adapters, live browser proof, researcher-owned callback paths, approved-fixture-only classes, and classes not yet automated. Runtime readiness means code/configuration is present, not that the class has been exercised or a bug exists. The current browser-executed XSS adapter is classified as a live proof-capable path only when Playwright is available and browser recon is enabled.

Not every vulnerability class is universally automatable. Business logic and file-handling proof require researcher-owned sandbox fixtures; browser-executed XSS requires a controlled browser context; deeper injection proof requires class-specific controlled fixtures. Arbitrary vulnerability chains are not claimed as proven: the current executable end-to-end chain adapter is SSRF through an in-scope open redirect. Other combinations remain unproven until their own safe chain adapters exist.

## Context-aware research and chain proof

The live validator uses response metadata already obtained by its bounded HEAD check to classify broad technology signals, authentication state, and endpoint surface type. It does not add a fingerprinting request. Raw response headers are discarded after classification; persistent memory stores only normalized labels keyed by a one-way endpoint fingerprint. These labels are prioritization context, not proof of a technology version or vulnerability.

Contextual Bayesian learning is keyed by vulnerability class, technology, authentication state, and surface type. Live-target observations and researcher-owned/approved fixture outcomes are recorded in separate channels; fixture results cannot inflate live-target class rewards. The contextual score changes scheduling only and never authorizes a request or upgrades a finding.

The existing SSRF → in-scope open redirect → researcher-owned callback validator now returns its qualified proof package to the autonomous cycle. The package is bound to both scope references, checked for two independent callback-token matches, and passed through the central evidence/report gate once. Its dependency artifact digest is verified before the edge can be marked proven.

Other vulnerability-chain combinations remain hypotheses until a class-specific adapter supplies independently reproducible dependency and combined-impact evidence. An optional approved chain-edge fixture adapter can now validate configured class-pair edges after independent component proofs and fresh scope checks; this proves only the fixture's behavior and is not a live-target chain result. Arbitrary production chain coverage is not claimed. Capability telemetry exposes this distinction.

The approved fixture sweep now includes authentication, authorization/IDOR, API exposure, JWT, OAuth, privilege escalation, information disclosure, prototype pollution, deserialization, WebSocket, CSRF, HTTP Host-header sinks, generic/SQL/NoSQL/command/template injection, XXE, traversal, business logic, race conditions, cache, file handling, and protocol fixture profiles. Each configured class uses a researcher-owned fixture URL plus a separate in-scope `target_url` and current `scope_reference`; the fixture host itself does not need to be a bounty asset. The worker sends only the fixture profile to the owned fixture service, not to the production target. Fixture-only results are excluded from report emails and production findings. The complete sweep is configurable up to all registered profiles; classes without a configured fixture and current eligible subject endpoint remain blocked. See [the approved fixture protocol](docs/approved-fixture-protocol.md) for request/response contracts and chain-edge configuration.

## Eight engineering pillars

1. Program discovery and current structured-scope enforcement.
2. Surface discovery across HTTP, browser routes, forms, JavaScript indicators, and OpenAPI metadata.
3. Policy-compliant live-target validation using class-specific, non-destructive adapters across all eligible in-scope assets.
4. Researcher-owned account, callback, and sandbox workflows for classes that cannot be safely proven on arbitrary production assets.
5. Cross-endpoint chain hypothesis generation and independent component revalidation; a chain is proven only with a demonstrated dependency and combined impact.
6. Reproducible evidence qualification, duplicate review, impact gating, and professional PoC/report preparation.
7. Durable research state, phase checkpoints, retry queues, provider fallback, and privacy-minimized AI triage.
8. Capability telemetry and regression tests that distinguish implemented, configured, executed, and evidence-proven states.

These pillars make the system autonomous within program authorization and technical limits; they do not imply universal vulnerability-class or arbitrary-chain coverage.

## Safety and evidence

- Explicit automated-testing permission at program level is mandatory for active validation.
- The global automation approval flag, current program policy, structured scope, submission eligibility and asset-specific restrictions are rechecked at five-second intervals during active work; failed refreshes stop target activity. Bounty eligibility is reward metadata only and is never a research gate.
- Scanner-rate limits authorize reconnaissance only, not active validation.
- AI recommendations are hypotheses, never proof or authorization.
- Every native HTTP(S) request and HTTPX/TLSX CLI probe is pinned to a globally routable DNS answer; Chromium uses pinned host-resolver rules for browser sessions. Mixed/private DNS answers are rejected. Katana is configured to exclude private-IP destinations and disable redirects. Target-tool subprocesses do not inherit environment proxy settings. TLS SNI and certificate verification retain the original hostname.
- URL-scoped path checks reject literal and encoded traversal before any request.
- No brute force, destructive requests, real-user data access, metadata probing, persistence, or exfiltration. A literal private IP is reachable only when the exact URL asset is explicitly in structured scope, one target at a time; loopback, link-local, reserved, and unlisted private destinations remain blocked.
- Only reproducible findings with class-specific proof and demonstrated impact can be emailed.
- Email is pinned to Ineed2pnaga@gmail.com. Nothing is submitted to HackerOne.

## Configuration

Required:
- HUNTER350_AUTOMATION_APPROVED=true
- HACKERONE_USERNAME
- HACKERONE_API_TOKEN
- SMTP_HOST
- SMTP_PORT
- SMTP_USER
- SMTP_APP_PASSWORD
- HUNTER350_RESEARCH_STATE=/data/research.json for Northflank persistent storage

Optional:
- All currently due, policy-eligible programs are processed each worker cycle; there is no program-count batch ceiling. Per-program asset, endpoint, browser, Nuclei and chain cursors resume unfinished pages.
- Scope pagination cursor is persistent; eligible concrete in-scope assets are inventoried without a fixed total-asset ceiling.
- Wildcard discovery uses persistent Cert Spotter CT pagination. Set HUNTER350_CERTSPOTTER_API_KEY (or CERTSPOTTER_API_KEY) to authenticate and raise the provider's unauthenticated query limits; the key is read from the runtime environment and never stored in research memory. Without a key, the provider's unauthenticated query allowance applies.
- Worker scheduler yield is fixed at one second; HUNTER350_WORKER_INTERVAL_SECONDS is not read by the current worker.
- HUNTER350_BROWSER_ENABLED (default true)
- HUNTER350_BROWSER_MAX_PAGES (default 10; persistent cursor continues through all eligible pages)
- HUNTER350_MAX_ASSETS, HUNTER350_MAX_LIVE_CHECKS, HUNTER350_MAX_FOLLOWUP_CHECKS, HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE, HUNTER350_MAX_CHAIN_HYPOTHESES_PER_CYCLE and related throughput variables (positive integer page sizes; no fixed total-coverage ceiling)
- H350_SYNTHETIC_RESOURCE_ID, H350_SYNTHETIC_MARKER, H350_AUTH_TARGET_TEMPLATE, and researcher-owned account tokens for authorization validation
- HUNTER350_ACCOUNT_VAULT_KEY (Fernet key stored as a Northflank secret) and HUNTER350_ACCOUNT_VAULT_PATH (default `/data/account_vault.bin`) for encrypted persistent target-app credentials
- H350_SSRF_CALLBACK_URL_TEMPLATE and H350_SSRF_VERIFIER_URL_TEMPLATE for SSRF validation



Target-application account provisioning is attempted only through an explicitly configured same-origin REST registration endpoint when the current HackerOne program policy explicitly permits signup and multiple test accounts and the researcher has enabled/consented to that program-specific adapter. Credentials are stored in the encrypted vault. If permission is unclear, a form needs verification, or the adapter is not configured, the worker emails the required secret names for manual handoff and continues unauthenticated research. Hunter350 never creates HackerOne accounts or bypasses CAPTCHA, email verification, MFA, or KYC.

Optional approved fixture conformance service:
- `HUNTER350_APPROVED_FIXTURES=https://YOUR-FIXTURE-SERVICE-DOMAIN` (single HTTPS origin; no JSON required)
- `HUNTER350_APPROVED_FIXTURE_ACK=I_OWN_OR_HAVE_WRITTEN_PERMISSION`
- The bundled service is deployed separately from `fixture_service/Dockerfile`; see [deployment guide](docs/fixture-service-deployment.md).
- The bundled service returns synthetic protocol/contract observations only. It does not test production vulnerabilities or contact the subject target. Fixture results are excluded from production findings and report emails.
- Legacy per-class JSON fixture mappings remain supported for researcher-owned class-specific sandbox applications.

There is no manual validation batch variable and no per-program validation-plan requirement.

## Tests

    python -m compileall -q hunter350 tests
    python -m unittest discover -s tests -v

GitHub Actions runs compilation and unit tests. These tests verify code behavior under mocks and controlled fixtures; they do not prove that a live bounty target is vulnerable. Confirm the deployed commit in Northflank worker logs.
