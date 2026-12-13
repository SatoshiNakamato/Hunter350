# Upstream integration status and proof-adapter roadmap

All five reconnaissance tools below are already integrated into Hunter350's production image as pinned upstream executables. Their output remains inventory or vulnerability leads; none bypasses the evidence pipeline.

## Integrated upstream tools

| Tool | Pinned release | Runtime behavior |
|---|---:|---|
| ProjectDiscovery Katana | 1.9.0 | Whole-domain scope-filtered crawl; depth 2, low concurrency/rate; no form submission; skipped for path-limited URL assets where redirect containment cannot be guaranteed. |
| ProjectDiscovery Subfinder | 2.17.0 | Passive-only subdomain discovery; results must pass exact current wildcard scope checks before active use. |
| ProjectDiscovery httpx | 1.13.1 | Exact in-scope URL inventory; no redirect following; metadata only. |
| ProjectDiscovery tlsx | 1.4.0 | TLS certificate/SAN/protocol/cipher inventory for domain-scoped assets; path-scoped URL assets are skipped. |
| OWASP Amass | 5.1.1 | Installed but disabled by default; enable with `HUNTER350_AMASS_ENABLED=true` after reviewing provider configuration and resource use. Passive-only. |

Source licenses and notices are preserved in the production image. See [the integration details](UPSTREAM_TOOL_INTEGRATION.md) and `LICENSES/UPSTREAM_NOTICES.md`.

## Required integration contract

Every adapter must provide:

1. Exact program handle and HackerOne scope reference for each result.
2. Fresh structured-scope and policy checks before active requests and before retaining observations.
3. Persistent per-tool pagination/resume; no permanent stop after a fixed batch.
4. Program-policy rate limiting, no redirects into unapproved hosts, and no DNS rebinding into private networks unless the exact private IP is itself explicitly in scope.
5. Ephemeral raw output and allowlisted, sanitized persistent metadata.
6. Tests proving out-of-scope hosts, redirects, private-network resolutions and scope changes are rejected.
7. Findings routed to the existing evidence pipeline as leads. Only registered live proof adapters with reproducible PoCs and demonstrated impact can promote findings or trigger an email report.

## Next proof-adapter development priorities

The current production live proof registry covers researcher-owned callback SSRF, isolated-browser XSS, researcher-owned synthetic authorization/IDOR, and anonymous API exposure. The registered production chain edge covers SSRF through an in-scope open redirect to a researcher-owned callback. CORS and standalone open-redirect checks remain live signals; SQLi, NoSQLi, SSTI, XXE, command injection and similar classes remain fixture-backed until a class-specific live validator can prove impact against researcher-owned test data.

Recommended next adapters:

- **SQL injection**: non-destructive differential checks with negative controls and typed evidence; syntax errors alone remain leads.
- **SSTI**: numeric arithmetic canaries with repeated controls; no command execution or sensitive-object access.
- **CORS**: browser-origin proof in a fresh context, demonstrating readable cross-origin content without accessing user data.
- **Open redirect**: two independent reserved `.invalid` canaries, no redirect following, and a typed proof package before registering the chain edge.
- **XXE**: only an owned callback verifier and synthetic harmless entity; no filesystem or metadata-service reads.

Each new class needs a separate validator, exact scope binding, negative controls, evidence package, reproducible PoC, demonstrated impact and regression tests before it is registered. Do not expand the registry merely because a scanner or payload matched.

## Public payload intelligence

Public sources are pinned and indexed for sanitized methodology learning. Only reviewed inert markers are used by live canary adapters. Full public payload collections remain reference-only or fixture-only; do not replay them wholesale against live targets.
