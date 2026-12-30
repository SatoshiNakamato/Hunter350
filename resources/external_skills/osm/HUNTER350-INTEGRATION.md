# OSM concepts adapted into Hunter350

Source: [Limbo0x01/osm](https://github.com/Limbo0x01/osm), MIT licensed. The selected source documents are retained verbatim under `resources/external_skills/osm/`; see `LICENSE` and `ATTRIBUTION.md`.

## Implemented in Hunter350

- **Browser-observed discovery:** `hunter350/browser.py` already renders in-scope pages and records forms plus XHR/fetch endpoints. Each request is checked against current scope and browser-automation permission; the one-page browser session and cgroup watchdog remain in force.
- **Persistent recon relationships:** `hunter350/recon_map.py` now stores page-to-endpoint relationships, source provenance, first/last-seen timestamps and observation counts in the existing local research SQLite database. It stores fingerprints and sanitized route templates, not query values, response bodies, cookies or tokens. Per-program retention is capped at 10,000 nodes and 20,000 edges.
- **Live AI context:** `hunter350/ai_analysis.py` adds a bounded, sanitized recon-map snapshot to the matching program's AI prompt. It is explicitly labelled as observations, never proof or authorization.
- **Account-aware IDOR proof:** `hunter350/account_vault.py` and `hunter350/account_access.py` provide encrypted, program-scoped researcher A/B test-account credentials and synthetic-resource readiness. `hunter350/live_proof_registry.py` already registers `owned_synthetic_authorization.v1` for `authorization`, `idor`, and `api_exposure`; `hunter350/class_proof_contracts.py` requires distinct researcher-owned accounts, a synthetic resource, Account A marker observation, and Account B owner-marker observation. This is the Hunter350 equivalent of OSM’s `prove_access` flow. Account creation remains operator-controlled; no third-party account access or automatic signup is introduced.
- **Scope enforcement:** `hunter350/scope.py`, `hunter350/scope_guard.py` and `hunter350/safe_http.py` provide the existing fail-closed scope checks. The OSM Go network jail is not copied into the Python runtime; browser requests continue to be independently scope-checked.
- **Adaptive skill retrieval:** `hunter350/external_skills.py` selects a small set of complete skill documents from both vendored libraries, with a prompt character budget. The documents are quoted untrusted reference material; no commands, installers, scanners or PoCs are executed.

## Curated OSM skills copied

30 skills cover GraphQL, IDOR, SSRF, XSS, SQL injection, request smuggling, business logic, JWT, OAuth, mass assignment, CORS, CSRF, race conditions, API-key exposure, account takeover, hidden parameters, source-code review, network and ownership recon, prototype pollution, path traversal, file uploads, cache deception, WebSockets, prompt injection, and bug identification.

CTF-only, malware, EDR-evasion, shellcode, exploit-development, denial-of-service and brute-force material was deliberately excluded.

## Deliberate non-port

The OSM agent is a separate Go/browser/sandbox runtime and is not installed in the 512-MiB Northflank worker. Its `prove_access` concept is already represented by Hunter350’s trusted owned-synthetic-authorization adapter and typed proof contract; the OSM implementation itself is not copied. All comparisons remain limited to operator-provided test accounts and synthetic private markers, with current scope and evidence gates controlling each request.

## Operational boundaries

No Northflank deployment or worker restart is part of this change. No account signup, destructive test, external bounty submission, or automatic report email is introduced.