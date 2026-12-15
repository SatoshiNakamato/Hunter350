# Integrated reconnaissance and public PoC intelligence

## Upstream tools

Hunter350 uses pinned upstream executables, not a wholesale copy of five unrelated Go applications. This keeps their original code and release lifecycle intact while our Python adapters enforce Hunter350's exact scope references, request pacing and signal-only evidence contract.

| Tool | Pinned release | Purpose | License |
|---|---:|---|---|
| ProjectDiscovery Katana | 1.9.0 | Scope-filtered crawling and JavaScript endpoint discovery | MIT |
| ProjectDiscovery Subfinder | 2.17.0 | Passive subdomain discovery | MIT |
| ProjectDiscovery httpx | 1.13.1 | HTTP metadata inventory, no redirects | MIT |
| ProjectDiscovery tlsx | 1.4.0 | TLS certificate/protocol inventory | MIT |
| OWASP Amass | 5.1.1 | Optional passive asset graph | Apache-2.0 |

Sources: [Katana](https://github.com/projectdiscovery/katana), [Subfinder](https://github.com/projectdiscovery/subfinder), [httpx](https://github.com/projectdiscovery/httpx), [tlsx](https://github.com/projectdiscovery/tlsx), [Amass](https://github.com/owasp-amass/amass). See LICENSES/UPSTREAM_NOTICES.md. The production image carries the exact upstream license files under /usr/share/licenses/hunter350-upstream/.

The adapters retain only scope-verified endpoint and metadata observations. They never promote findings to proof. Subfinder and Amass are passive-only. HTTPX receives per-target JSONL inputs with the original hostname and a pre-resolved public IP, so its connections remain pinned while preserving Host/SNI; redirects and scheme fallback are disabled. TLSX connects to a pre-resolved public IP with the original hostname as SNI and certificate verification enabled. Katana is used only for whole-domain/wildcard assets, excludes private-IP destinations, disables redirects, and applies the exact host crawl filter. All CLI subprocesses have inherited proxy variables removed. URL-asset path scopes are handled by the native pinned HTTP surface adapter instead of Katana. Missing executables are reported as unavailable, not silently treated as successful.

Amass is installed but opt-in because it overlaps with Subfinder and has higher operational cost. Set HUNTER350_AMASS_ENABLED=true only after reviewing provider configuration and resource use. This switch does not change scope checks.

## Public PoC learning

The public disclosure corpus is a research-prioritization source, not a target list or an authorization source. It extracts vulnerability taxonomy, methodology patterns, root-cause themes, impact categories and remediation signals. It redacts URLs, credentials and opaque tokens and does not store replayable payloads or raw request/response material.

The user-requested seed is [HackerOne report 806055](https://hackerone.com/reports/806055). If HackerOne serves the report body publicly, Hunter350 indexes its sanitized public metadata. If the page requires JavaScript or authentication, the record remains pending; Hunter350 does not fabricate the report title, PoC or findings.

Additional future sources must be explicitly allowlisted and publicly accessible. A disclosed PoC is never executed against its original affected target. Learning can inform hypotheses only; every test must independently pass the current program's scope and policy gate, and every finding still needs the existing class-specific proof validator.

## Repository file permissions

The self-maintenance agent may create new approved source, test, documentation and learning-data files and may update approved non-protected source modules. It has no delete action. Publication rejects any Git diff containing a deletion, rename or path outside the approved proposal list. Protected policy, scope, evidence, credential, workflow and deployment files remain unavailable to generated edits. Changes are published as a branch/PR for review; no automatic merge or report submission occurs.
