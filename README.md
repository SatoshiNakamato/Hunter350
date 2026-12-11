# Hunter-350

Hunter350 autonomously discovers public HackerOne bounty programs, processes them sequentially, reads current policy and structured scope, performs bounded reconnaissance, runs supported automatic validation adapters, and emails only evidence-backed PoCs for manual review.

It never submits reports to HackerOne.

## Background worker

The Northflank background worker runs continuously:
- Starts a hunt immediately.
- Processes up to five due programs per cycle in discovery order (configurable up to ten).
- Skips programs whose policy does not authorize automation and advances to the next.
- Uses persistent state at /data/research.json when the /data volume is mounted.
- Repeats after the configured worker interval (default one hour).

A completed or policy-skipped program receives the configured cooldown (default 24 hours). Transient failures receive exponential retry rather than a full cooldown.

## Autonomous coverage

Current automatic checks include CORS preflight, reflected-input canaries, SQL syntax-error canaries, inert template arithmetic, open-redirect canaries, read-only GraphQL, researcher-owned synthetic authorization/authentication checks, and owned-callback SSRF. When both components are found and an owned callback is configured, the worker can execute an SSRF-through-open-redirect chain.

A headless Chromium browser renders up to two already-discovered in-scope pages per program. It inventories rendered links, forms, field names/types, XHR/fetch routes and console-error hashes. It blocks out-of-scope hosts, non-public DNS, downloads, WebSockets, service workers, form submissions and all write methods. A restricted worker terminal runs fixed DNS and TLS commands (dig and OpenSSL) against validated public in-scope hosts; it does not accept arbitrary AI-generated shell commands. HTML form methods and OpenAPI methods are inventoried; known write-only routes are excluded from generic GET probes. JavaScript static indicators are analyzed with redacted source context.

Not every vulnerability class is universally automatable. Business logic and file-handling proof require researcher-owned sandbox fixtures; browser-executed XSS requires a controlled browser context; deeper injection proof requires class-specific controlled fixtures. Arbitrary vulnerability chains are not claimed as proven: the current executable end-to-end chain adapter is SSRF through an in-scope open redirect. Other combinations remain unproven until their own safe chain adapters exist.

## Safety and evidence

- Explicit automated-testing permission at program level is mandatory for active validation.
- Current structured scope, bounty eligibility, submission eligibility and asset-specific restrictions are rechecked.
- Scanner-rate limits authorize reconnaissance only, not active validation.
- AI recommendations are hypotheses, never proof or authorization.
- No brute force, destructive requests, real-user data access, private-network/metadata probing, persistence, or exfiltration.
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
- HUNTER350_MAX_PROGRAMS_PER_CYCLE (default 5, max 10)
- HUNTER350_PROGRAM_COOLDOWN_HOURS (default 24)
- HUNTER350_WORKER_INTERVAL_SECONDS (default 3600)
- HUNTER350_BROWSER_ENABLED (default true)
- HUNTER350_BROWSER_MAX_PAGES (default 2, maximum 2)
- H350_SYNTHETIC_RESOURCE_ID, H350_SYNTHETIC_MARKER, H350_AUTH_TARGET_TEMPLATE, and researcher-owned account tokens for authorization fixtures
- H350_SSRF_CALLBACK_URL_TEMPLATE and H350_SSRF_VERIFIER_URL_TEMPLATE for SSRF validation

There is no manual validation batch variable and no per-program validation-plan requirement.

## Tests

    python -m compileall -q hunter350 tests
    python -m unittest discover -s tests -v

GitHub Actions runs compilation and unit tests. These tests verify code behavior under mocks and controlled fixtures; they do not prove that a live bounty target is vulnerable. Confirm the deployed commit in Northflank worker logs.
