# Upstream integration roadmap

This roadmap identifies mature upstream tools that can improve Hunter350's asset discovery and coverage. None of these tools' findings should bypass the existing class-specific proof pipeline.

## Priority 1 — discovery breadth

- **ProjectDiscovery Subfinder v2.17.0**: passive subdomain enumeration for wildcard assets. Persist source results, then require exact current HackerOne scope membership before any active request.
- **ProjectDiscovery Katana v1.9.0**: crawl in-scope pages and JavaScript routes, export headless traffic, and discover forms and lazy-loaded endpoints. Disable form submission by default and enforce the scope guard on every navigation, resource and redirect.

## Priority 2 — HTTP and TLS inventory

- **ProjectDiscovery httpx v1.13.1**: HTTP metadata and technology inventory. Use JSONL target input with explicit target-IP pinning, no redirect following, and policy-derived request rates. Keep output as observations only.
- **ProjectDiscovery tlsx v1.4.0**: certificate/SAN, TLS protocol and cipher inventory for explicitly in-scope TLS endpoints. Metadata alone is not a finding.

## Priority 3 — optional passive graph

- **OWASP Amass v5.1.1**: consider after Subfinder is stable. It overlaps with passive subdomain enumeration but offers a larger asset graph and durable backlog; avoid running both without source deduplication and a shared scope gate.

## Required integration contract

Every adapter must provide:

1. Exact program handle and HackerOne scope reference for each result.
2. A fresh structured-scope and policy check before active requests and before retaining observations.
3. Per-tool persistent pagination/resume; no permanent stop after a fixed batch.
4. Program-policy rate limiting, no redirects into unapproved hosts, and no DNS rebinding into private networks unless the exact private IP is itself explicitly in scope.
5. Ephemeral raw output and allowlisted, sanitized persistent metadata.
6. Tests proving that out-of-scope hosts, redirects, private-network resolutions and scope changes are rejected.
7. Findings routed to the existing evidence pipeline as leads. Only registered live proof adapters with reproducible PoCs and demonstrated impact can promote findings or trigger an email report.

## Proof-adapter development priority

The current production live proof registry covers SSRF and XSS; the live chain edge covers SSRF-to-open-redirect. The next high-value class adapters should be built around controlled evidence sources: BOLA/IDOR using two independently provisioned test accounts and a researcher-owned synthetic object; SQL injection using non-destructive differential proof; SSTI using inert arithmetic plus a controlled marker; XXE using an owned callback; and authorization bypass using distinct account roles. Each needs a separate validator, scope-bound evidence package, reproducible PoC and negative-control tests before it is registered.
