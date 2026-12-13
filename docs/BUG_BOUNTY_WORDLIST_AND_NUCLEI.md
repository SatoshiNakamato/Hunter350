# Wordlist-driven discovery and Nuclei workflow

Use only for assets explicitly listed as in-scope by the relevant HackerOne program. The literal `target.com` in examples is a placeholder, not a target. The operator must derive `IN_SCOPE_HOST` from the current program asset inventory; do not substitute a discovered third-party host or an out-of-scope dependency.

## 1. Search-engine discovery query

For a program that explicitly lists `example.com` and permits passive search-engine reconnaissance, the query shape is:

```text
site:*.example.com ext:php
```

Replace `example.com` with the exact in-scope registrable domain. Search results are leads only. Confirm every hostname against the current program scope before any request.

## 2. Large local web-content wordlist

Hunter350 vendors SecLists' `raft-large-words.txt` at `resources/wordlists/raft-large-words.txt`. The upstream file currently contains **119,600 lines** (about 1.05 MB). Research eligibility follows HackerOne's submission-eligible scope flag, not bounty eligibility, so non-bounty VDP assets are researched too. The runtime pages the combined large/common path dictionaries in batches of 100, carries a wordlist offset and content digest in persistent research state, and resumes after worker restarts. Each page is merged into the autonomous validation queue and receives scope-rechecked, non-mutating HEAD plus bounded Range-GET checks (plus reserved Host-header and private-route suffix checks where applicable). The surface cursor is not acknowledged until the active validation page has been traversed; target-specific backoffs and incomplete responses keep the page queued. A completed terminal offset is retained so the worker does not restart from word one. A changed dictionary digest resets the cursor safely.

- [Upstream file and line count](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/raft-large-words.txt)
- [SecLists license](https://github.com/danielmiessler/SecLists/blob/master/LICENSE)

For manual authorized content discovery, after installing ffuf and deriving the exact host from the current program scope:

```bash
go install github.com/ffuf/ffuf/v2@latest
export IN_SCOPE_HOST="example.com"
ffuf -w resources/wordlists/raft-large-words.txt \
  -u "https://$IN_SCOPE_HOST/FUZZ" \
  -rate 1 -t 1 -timeout 8 -maxtime 0 \
  -mc all -fc 404 -of json -o ffuf_raft_large_results.json
```

Use this only when the program permits active content discovery. Confirm the host is an exact current in-scope asset before starting. Review every result; do not automatically follow redirects or probe discovered hosts.

## 3. Historical URL collection

The original pipeline uses `waybackurls`, `uro` and `httpx`. It must not send all historical hosts to httpx without filtering. Use an allowlist file generated from the program's current scope inventory:

```bash
export IN_SCOPE_HOST="example.com"
printf '%s\n' "$IN_SCOPE_HOST" | waybackurls \
  | uro \
  | awk -v d="$IN_SCOPE_HOST" '{
      u=$0; sub(/^https?:\\/\\//,"",u); sub(/[:\\/].*$/,"",u);
      if (u==d || (length(u)>length(d) && substr(u,length(u)-length(d),1)=="." && substr(u,length(u)-length(d)+1)==d)) print $0
    }' \
  | sort -u > historical_in_scope_urls.txt
```

The filter is intentionally exact-domain/subdomain-boundary matching; a hostname such as `notexample.com` must not pass. Hunter350's runtime must additionally re-check the exact HackerOne scope reference and asset policy immediately before each request. The shell pipeline is a manual research aid, not a replacement for the runtime scope gate.

If you want only URLs with query strings:

```bash
grep -F '?' historical_in_scope_urls.txt | sort -u > historical_in_scope_parameters.txt
```

## 4. Probe candidate URLs with httpx

```bash
httpx -l historical_in_scope_urls.txt -silent -follow-redirects=false \
  -rate-limit 1 -threads 1 -timeout 8 -retries 0 \
  -status-code -title -tech-detect \
  -o httpx_in_scope_inventory.txt
```

Do not enable redirect following for scope discovery. A redirect destination is a separate scope decision. Use the output as inventory; it is not proof of a vulnerability.

## 5. Nuclei templates: update, inspect, then run

Install/update commands (on a supported Linux/macOS runner):

```bash
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -version
nuclei -update-templates
```

First inspect template IDs and metadata. Do not run an unreviewed fuzzing directory against production:

```bash
nuclei -tl -tags misconfig,exposure,cors,redirect
```

Hunter350 now installs **Nuclei v3.11.1** in the runtime image and runs it as a resumable validation phase against discovered in-scope HTTP/HTTPS endpoints. It refreshes official templates daily and re-scans unchanged target inventories when templates change or the configurable rescan interval expires, stores only sanitized match metadata, and rechecks the current structured scope before scanning and before retaining each match. Nuclei runs use a persistent target/template/output directory and graceful SIGINT resume state on process timeout.

The autonomous runner rechecks structured scope and program policy again after each Nuclei process completes; a scope change during a long scan leaves that page pending. The autonomous runner uses persistent pagination (100 targets per cycle by default, configurable without an artificial upper clamp; there is no total target cap), a 10 requests/second default, configurable without an arbitrary upper clamp, with 10-way default concurrency/bulk size; explicit program rate limits always reduce the configured rate. It parses template YAML before staging it, checks every HTTP request's method, path, raw request, Host/:authority header and each pipelined request, binds URL-asset template paths to the exact declared path prefix, rejects mixed-protocol/workflow/self-contained templates and external hosts, and explicitly re-includes the reviewed safe template directory to bypass Nuclei's default file-ignore list. It overrides Nuclei's default ignored `fuzz`, `local`, and `txt-service` tags with `-include-tags fuzz,local,txt-service,intrusive,unsafe` (adding `oast` only when `HUNTER350_NUCLEI_INTERACTSH_OWNED=true` and a valid HTTPS server URL are explicitly configured), while the explicit `-exclude-tags` denylist still blocks DoS, brute-force, and destructive templates. It enables HTTP templates and high-aggression DAST fuzzing, including intrusive-tagged HTTP templates across their declared HTTP methods when they pass the destructive-template preflight, and OAST templates when a researcher-owned Interactsh server is configured. It does not follow redirects, does not use public Interactsh by default, and blocks DoS, brute-force, and destructive template tags. Scanner output is written to ephemeral storage and reduced to allowlisted metadata before persistence. The explicit tag denylist is limited to DoS, brute-force, and destructive families; it does not suppress fuzzing, intrusive, or owned-OAST categories. DELETE/TRACE/CONNECT and state-changing WebDAV methods are rejected separately; POST/PUT/PATCH and read-only extended methods remain eligible. The Nuclei `unsafe: true` property is not itself a blanket exclusion: raw requests and HTTP pipelining remain eligible only after every request line, method and Host/:authority value passes the same-target preflight. Foreign callback authorities are rejected even when the template uses the owned OAST macro. The separate Hunter350 Playwright stage provides headless browser research with its own scope-aware request controls.

For a manual run using the same policy:

```bash
nuclei -l historical_in_scope_urls.txt \
  -t /path/to/preflighted-same-target-http-templates \
  -include-templates /path/to/preflighted-same-target-http-templates \
  -type http -severity info,low,medium,high,critical \
  -rate-limit 1 -concurrency 1 -bulk-size 1 \
  -retries 0 -timeout 8 -disable-redirects \
  -restrict-local-network-access \
  -include-tags fuzz,local,txt-service,intrusive \
  -exclude-tags dos,denial-of-service,stress,flood,load-test,bruteforce,brute-force,password-spray,destructive,credential-stuffing \
  -dast -fuzz-aggression high -no-interactsh \
  -jsonl -omit-raw -omit-template -o nuclei_reviewed_templates.jsonl
```

Set `HUNTER350_NUCLEI_INTERACTSH_OWNED=true`, the Interactsh URL and token only for a server you control. If you do not operate an Interactsh server, omit both options; Hunter350 disables OAST rather than sending callbacks to a public third-party service. The runtime command uses `-no-interactsh` in that case.

Nuclei matches remain leads, never report-grade proof. Raw scanner output is written to ephemeral storage and reduced to allowlisted match metadata before anything is persisted; extracted values, secrets, and request/response pairs are never retained. A class-specific validator must reproduce the issue and establish impact before an email report is generated. Nuclei is not allowed to submit HackerOne reports.

## 6. Your supplied techniques added to the catalog

- Profile-name `{{7*7}}`: inert SSTI arithmetic signal, restricted to a researcher's own account and own rendered output. A result of `49` is a signal, not standalone proof of impact.
- Password-reset Host header: controlled origin-only check using a researcher-owned account and reserved invalid hostname. Inspect only the generated link hostname; never redeem, retain, or expose the token.
- Private-route `.css` suffix: controlled cache-header comparison on the researcher's own private page. Do not poison a shared cache or request another user's content.

These techniques are represented in `resources/payloads/payload_catalog.json`. Additional user payloads belong in `resources/payloads/custom_payloads.json` and must include class, expected observation, evidence requirements and safety notes.

## 7. Current coverage gaps that must not be disguised as findings

- Scope asset types actively supported: URL, DOMAIN, WILDCARD. Explicit HTTP or HTTPS URL assets are supported, and DOMAIN/WILDCARD assets are scanned on both default HTTP and HTTPS ports.
- Not yet supported end-to-end: native IP_ADDRESS/CIDR scope records, non-default ports, Android/iOS app assets, source-code assets, and other non-web asset types. A private IP explicitly listed as a URL asset is supported by Nuclei on an isolated one-target page; other live validators still use public-only DNS-pinned transport. The worker never disables local-network protection for hostnames or unlisted IPs.
- Nuclei execution is HTTP-only. DNS, TCP, SSL, WebSocket, file, code, and Nuclei workflow templates are not currently run. Headless browser checks use the separate scope-aware Playwright stage.
- Registered live component proof adapters currently cover SSRF and XSS. The registered chain-edge adapter covers the SSRF-to-open-redirect chain only. Other vulnerability classes remain signal-only or fixture-only until independent class-specific live validators and evidence adapters are implemented.
- Do not expand this coverage by relaxing proof gates. Every new class needs a trusted adapter, origin-bound evidence, fresh scope verification, a reproducible PoC, and demonstrated impact.

## 8. Upstream collections

- [SecLists Web Content common.txt](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/common.txt)
- [SecLists raft-medium-words.txt](https://github.com/danielmiessler/SecLists/blob/master/Discovery/Web-Content/raft-medium-words.txt)
- [SecLists Web Content directory](https://github.com/danielmiessler/SecLists/tree/master/Discovery/Web-Content)
- [Assetnote Wordlists](https://wordlists.assetnote.io/)
- [FuzzDB](https://github.com/fuzzdb-project/fuzzdb)
- [PayloadsAllTheThings SSTI references](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Template%20Injection)
- [PayloadsAllTheThings Web Cache Deception references](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Web%20Cache%20Deception)
- [PayloadsAllTheThings repository](https://github.com/swisskyrepo/PayloadsAllTheThings)
- [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates)
- [Nuclei official running guide](https://docs.projectdiscovery.io/tools/nuclei/running)

Do not copy entire upstream repositories into the Hunter350 image. Pin imported revisions, preserve licenses, select only relevant lists/templates, and review updates before use.


## 9. Recommended upstream integrations for the next development phase

These are recommended additions, not yet enabled in Hunter350. Import tools as pinned, reviewed binaries and route every output through the same current-scope guard. Their matches remain leads, not proof.

1. **ProjectDiscovery Katana v1.9.0 — endpoint discovery first.** Add scope-aware crawling for JavaScript routes, forms and lazy-loaded content, using its headless traffic export. Keep form submission disabled by default; never crawl or request an external host just because a page links to it.
2. **ProjectDiscovery httpx v1.13.1 — HTTP inventory and target pinning.** Use JSONL input/output with the exact target IP pinned, no redirect following, and program-policy rate limits. Keep its output as surface metadata, not vulnerability evidence.
3. **ProjectDiscovery Subfinder v2.17.0 — passive wildcard discovery.** Run passive sources for wildcard assets, then compare every hostname against current structured scope before active probing. Keep API keys in runtime secrets, never repository variables or logs.
4. **ProjectDiscovery tlsx v1.4.0 — TLS inventory.** Add certificate, SAN, protocol and cipher metadata for explicitly in-scope TLS endpoints; do not treat certificate details alone as a vulnerability.
5. **OWASP Amass v5.1.1 — optional passive asset graph.** Consider only after Subfinder is integrated and durable cursor/state handling is proven; it overlaps with passive discovery and adds operational weight.

Recommended order: Subfinder + Katana first, httpx target pinning second, tlsx third. Before enabling any tool, add a per-tool persistent cursor, exact scope-reference propagation, redirect/DNS controls, raw-output sanitization, policy-aware rate limiting, and regression tests for out-of-scope rejection. Keep each tool's output in the observation/signal layer; only independent class-specific validators may create report-grade evidence.
