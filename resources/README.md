# Hunter350 research resources

This directory contains Hunter350-owned, reviewable starter resources. It is intentionally **not** a vendored copy of third-party wordlists or exploit collections. The upstream collections are large, change frequently, and carry their own licenses and safety considerations. Use the links below as maintained upstream sources; import only the specific lists/templates that the program policy permits.

## Upstream wordlists and payload research

- [SecLists](https://github.com/danielmiessler/SecLists) — URL, directory, parameter, discovery and fuzzing wordlists (MIT).
  - [Web Content common.txt](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)
  - [raft-medium-words.txt](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/raft-medium-words.txt)
  - [Web Content wordlist directory](https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content)
- [Assetnote Wordlists](https://wordlists.assetnote.io/) — regularly refreshed content-discovery and subdomain wordlists.
- [FuzzDB](https://github.com/fuzzdb-project/fuzzdb) — discovery and application fault-injection dictionaries.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — vulnerability-specific techniques and payload references (MIT).
  - [Server-Side Template Injection references](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection)
  - [Web Cache Deception references](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Web%20Cache%20Deception)
- [ProjectDiscovery Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates) — community detection templates (MIT).
- [Nuclei CLI](https://github.com/projectdiscovery/nuclei) and [official usage documentation](https://docs.projectdiscovery.io/tools/nuclei/running).

## Local layout

- `wordlists/common_paths.txt`: small starter list for candidate path discovery.
- `wordlists/raft-large-words.txt`: vendored SecLists RAFT large web-content wordlist (119,600 lines; see upstream attribution and license).
- `wordlists/api_parameters.txt`: parameter-name candidates only; values are not guessed.
- `payloads/payload_catalog.json`: class-tagged benign validation markers and test procedures.
- `payloads/custom_payloads.json`: user-maintained extension point. Add entries here; do not edit upstream files.
- `research_tips/00_core_bug_bounty_skills.json`: always-on, cross-domain bug-bounty coverage and current-program reportability preflight skills. Details and source review: [BUG_BOUNTY_SKILLS.md](../docs/BUG_BOUNTY_SKILLS.md).

## Important execution contract

Resources are inputs, not authorization. Before any request, Hunter350 must resolve the exact current program asset and its scope reference, evaluate both program and asset instructions, and check the destination again immediately before sending. Never expand wildcard scope into guessed hosts. Do not follow redirects to another host. Stop on 429/Retry-After and honor the server's requested delay. No proxy/account rotation, concurrency escalation, brute-force authentication, destructive tests, data extraction, or out-of-scope probes.

The starter wordlists are not yet a claim of complete discovery coverage. A wordlist candidate is an inventory lead until the existing scoped discovery/validation pipeline actually processes it and records its source and scope binding.

## Attribution and licensing

The vendored `raft-large-words.txt` is from [SecLists](https://github.com/danielmiessler/SecLists), licensed under MIT; see the [upstream LICENSE](https://github.com/danielmiessler/SecLists/blob/master/LICENSE). Third-party collections remain at their upstream repositories and retain their own licenses. SecLists, PayloadsAllTheThings and Nuclei Templates identify MIT licensing in their repositories. Check the current upstream LICENSE and individual template metadata before copying any third-party content into this repository. Keep attribution and license notices with any imported material.

## Public payload and PoC sources

`payloads/upstream_sources.json` records reviewed public references, exact upstream commit SHAs, and their licensing/ingestion rules. Sources include OWASP Hunting v1.0.2 (MIT), PayloadsAllTheThings, SecLists, FuzzDB, OWASP WSTG, PortSwigger Web Security Academy, and public vulnerability disclosures. The public README seeds for OWASP Hunting, PayloadsAllTheThings, SecLists, and FuzzDB are pinned to the exact commits recorded in the registry.

The bot does **not** download and blindly replay these repositories. Their contents include context-dependent and potentially destructive material. The live validation path now consumes only entries accepted by `load_safe_live_payloads()`: a narrow allowlist of inert arithmetic, reserved `.invalid` host/origin/redirect canaries, plain-text reflection markers, and benign syntax-error signals. Custom entries pass the same type, status, length, and dangerous-marker filters. Other payloads remain reference-only or fixture-only.

The safe markers feed the existing live signal checks (SSTI arithmetic, Host-header origin reflection, open redirect, and CORS). They remain leads, never proof. The class-specific evidence adapters and current scope/policy gates remain mandatory. No target-specific request from a public disclosure is replayed; public reports contribute sanitized methodology and impact patterns only.

To extend the corpus, add a source record with a verified license and provenance, then add a reviewed inert marker to `payload_catalog.json` or `custom_payloads.json`. Add a regression test proving the marker is rejected or accepted by the safe selector. Do not add raw command execution, file-read, credential, internal-network, brute-force, DoS, or state-changing payloads to the live catalogue.