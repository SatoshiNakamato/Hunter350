# Wordlist-driven discovery and Nuclei workflow

 
Nuclei is enabled by default in the production image. The 512-MiB Northflank
worker does not run the scanner locally: it dispatches bounded jobs to the
pinned GitHub Actions workflow, then polls and decrypts the returned artifact.
The workflow is serialized and uses a single worker, one request per batch,
and a conservative request-rate ceiling. Every target is rechecked against
current exact scope and program scanner policy. Template matches are leads,
not proof.

The remote executor requires two **separate Northflank runtime secrets**:

- `HUNTER350_GITHUB_TOKEN`: a fine-grained token for
  `SatoshiNakamato/Hunter350` with Actions read/write and Contents read
  permissions, so the worker can dispatch and poll `heavy-nuclei.yml`.
- `HUNTER350_HEAVY_RESULT_KEY`: a dedicated valid Fernet key used only to
  encrypt/decrypt the short-lived Nuclei result artifact.

The encrypted private state repository is only a backup for `research.json`.
Its `HUNTER350_STATE_GITHUB_TOKEN` is restricted to
`SatoshiNakamato/Hunter350-state` and cannot dispatch workflows in Hunter350.
Likewise, `HUNTER350_STATE_ENCRYPTION_KEY` is not the heavy-result key.
Do not copy either state secret into the Nuclei settings.

Set `HUNTER350_NUCLEI_ENABLED=true` and
`HUNTER350_NUCLEI_REMOTE_ENABLED=true`. The worker reports an explicit
readiness reason when either remote secret is missing. Local execution remains
off; no Nuclei binary is bundled into the 512-MiB Northflank image.

## 1. Search-engine discovery query

For a program that explicitly lists `example.com` and permits passive search-engine reconnaissance, the query shape is:

```text
site:*.example.com ext:php
```

Replace `example.com` with the exact in-scope registrable domain. Search results are leads only. Confirm every hostname against the current program scope before any request.

## 2. Large local web-content wordlist

Hunter350 vendors SecLists' `raft-large-words.txt` at `resources/wordlists/raft-large-words.txt`. The upstream file currently contains **119,600 lines** (about 1.05 MB). Research eligibility follows the manually supplied submission-eligible scope flag, not bounty eligibility, so non-bounty VDP assets are researched too. The runtime pages the combined large/common path dictionaries in batches of 100, carries a wordlist offset and content digest in persistent research state, and resumes after worker restarts. Each page is merged into the autonomous validation queue and receives scope-rechecked, non-mutating HEAD plus bounded Range-GET checks (plus reserved Host-header and private-route suffix checks where applicable). The surface cursor is not acknowledged until the active validation page has been traversed; target-specific backoffs and incomplete responses keep the page queued. A completed terminal offset is retained so the worker does not restart from word one. A changed dictionary digest resets the cursor safely.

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

The filter is intentionally exact-domain/subdomain-boundary matching; a hostname such as `notexample.com` must not pass. Hunter350's runtime must additionally re-check the exact manual scope reference and asset policy immediately before each request. The shell pipeline is a manual research aid, not a replacement for the runtime scope gate.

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

The autonomous runner rechecks current program conditions and structured scope at five-second intervals while Nuclei is running and again before retaining matches; any revocation or refresh failure interrupts the process and leaves the page pending. It uses persistent pagination (250 targets per cycle by default, with a saved cursor and no permanent total-target cap), policy-derived request pacing, and persistent target/template/output state.

Live-template preflight supports the non-mutating HTTP discovery path: GET, HEAD, OPTIONS, plus POST only for a body-only GraphQL `__typename` query. Query-parameter DAST fuzzing and payload dictionaries are enabled for GET templates. The runner does not apply a narrow tag allowlist: every staged template that passes destination, method, payload, and scope preflight is eligible; explicit DoS/brute-force/destructive deny tags remain. Referenced payload files are checked line-by-line and staged with their templates. The runner rejects request mutations (PUT/PATCH/DELETE and WebDAV writes), GraphQL mutations/data reads, redirects, HTTP pipelining, flow/unsafe templates, external authorities, and explicit DoS/brute-force/destructive, time-delay, command-execution, file-read, internal-network and data-extraction payload patterns. There is no fixed total target or payload-count ceiling: work is paginated and resumed; program rate policy, server Retry-After, and process interruption/resume are handled independently. A literal private IP is permitted only when the exact URL asset is explicitly in structured scope, and it is processed alone; loopback, link-local, multicast, unspecified, and reserved addresses remain blocked. All other pages retain `-restrict-local-network-access`. Nuclei matches remain leads until an independent class-specific validator establishes impact.

For a manual run using the same policy:

```bash
nuclei -l historical_in_scope_urls.txt \
  -t /path/to/preflighted-same-target-http-templates \
  -include-templates /path/to/preflighted-same-target-http-templates \
  -type http -severity info,low,medium,high,critical \
  -rate-limit 1 -concurrency 1 -bulk-size 1 \
  -retries 0 -timeout 8 -disable-redirects \
  -restrict-local-network-access \
  -include-tags local,txt-service,intrusive \
  -exclude-tags dos,denial-of-service,stress,flood,load-test,bruteforce,brute-force,password-spray,destructive,credential-stuffing \
  -dast -no-interactsh \
  -jsonl -omit-raw -omit-template -o nuclei_reviewed_templates.jsonl
```

Set `HUNTER350_NUCLEI_INTERACTSH_OWNED=true`, the Interactsh URL and token only for a server you control. If you do not operate an Interactsh server, omit both options; Hunter350 disables OAST rather than sending callbacks to a public third-party service. The runtime command uses `-no-interactsh` in that case.

Nuclei matches remain leads, never report-grade proof. Raw scanner output is written to ephemeral storage and reduced to allowlisted match metadata before anything is persisted; extracted values, secrets, and request/response pairs are never retained. A class-specific validator must reproduce the issue and establish impact before an email report is generated. Nuclei is not allowed to submit external reports.

## 6. Your supplied techniques added to the catalog

- Profile-name `{{7*7}}`: inert SSTI arithmetic signal, restricted to a researcher's own account and own rendered output. A result of `49` is a signal, not standalone proof of impact.
- Password-reset Host header: controlled origin-only check using a researcher-owned account and reserved invalid hostname. Inspect only the generated link hostname; never redeem, retain, or expose the token.
- Private-route `.css` suffix: controlled cache-header comparison on the researcher's own private page. Do not poison a shared cache or request another user's content.

These techniques are represented in `resources/payloads/payload_catalog.json`. The bot now selects live markers through `load_safe_live_payloads()`: the vulnerability class and type must be allowlisted; SSTI expressions must be numeric arithmetic only; reflection/error markers must be plain text; Host values and redirect/CORS destinations must use reserved `.invalid` names; cache markers must be a simple `.css` path; and control characters, active HTML, traversal, command syntax and external destinations are rejected. Additional user payloads can be added after deployment to `/data/custom_payloads.json` on the persistent volume (`HUNTER350_CUSTOM_PAYLOADS_PATH`); outside the container, the repository fallback is `resources/payloads/custom_payloads.json`. The worker reloads this file whenever it builds the live payload catalog, so a worker restart is not required after an atomic file replacement. Entries must use the documented JSON schema and pass the same strict filters before live use. Arbitrary executable payloads are not replayed; public PoC code remains reference material until converted into a reviewed, non-destructive marker and validated by a class-specific adapter. Other public payload material is reference-only or fixture-only, never blindly replayed.

## 7. Current coverage gaps that must not be disguised as findings

- Scope asset types actively supported: URL, DOMAIN, WILDCARD. Explicit HTTP or HTTPS URL assets are supported, and DOMAIN/WILDCARD assets are scanned on both default HTTP and HTTPS ports.
- Not yet supported end-to-end: native IP_ADDRESS/CIDR scope records, non-default ports, Android/iOS app assets, source-code assets, and other non-web asset types. A private IP explicitly listed as a URL asset is supported by Nuclei on an isolated one-target page; other live validators still use public-only DNS-pinned transport. The worker never disables local-network protection for hostnames or unlisted IPs.
- Nuclei execution is HTTP-only. DNS, TCP, SSL, WebSocket, file, code, and Nuclei workflow templates are not currently run. Headless browser checks use the separate scope-aware Playwright stage.
- Registered live component proof adapters currently cover SSRF and XSS. The registered chain-edge adapter covers the SSRF-to-open-redirect chain only. Other vulnerability classes remain signal-only or fixture-only until independent class-specific live validators and evidence adapters are implemented.
- Do not expand this coverage by relaxing proof gates. Every new class needs a trusted adapter, origin-bound evidence, fresh scope verification, a reproducible PoC, and demonstrated impact.

## 8. Upstream collections

- [OWASP Hunting v1.0.2 release and payload collection](https://github.com/OWASP/OWASP-Hunting/releases/tag/v1.0.2)
- [OWASP Hunting repository](https://github.com/OWASP/OWASP-Hunting)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [PortSwigger Web Security Academy — access control](https://portswigger.net/web-security/access-control) (public methodology reference)
- `resources/payloads/upstream_sources.json` records exact upstream commit pins, license status and ingestion rules.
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


## 9. Next development priorities

The upstream reconnaissance integrations (Katana, Subfinder, httpx, tlsx and optional Amass) are already present and pinned in the production image. See [the integration status](UPSTREAM_TOOL_INTEGRATION.md); do not duplicate these tools or bypass their scope adapters.

The highest-value remaining work is proof coverage, not adding more raw payload lists:

1. **CORS:** browser-origin proof in a fresh context, demonstrating readable cross-origin content without accessing user data.
2. **SQL injection:** non-destructive differential proof against a researcher-owned synthetic record with negative controls; syntax errors alone remain leads.
3. **SSTI:** repeated numeric arithmetic canaries against a researcher-owned synthetic field with control values; no command execution or sensitive-object access.
5. **Open redirect:** two independent reserved `.invalid` canaries, no redirect following, and a typed proof package before registering the SSRF chain edge.
6. **XXE:** only an owned callback verifier and synthetic harmless entity; no filesystem or metadata-service reads.

Each adapter must recheck exact current scope and program policy, capture a reproducible typed evidence package, demonstrate impact, and pass negative-control tests before registration. A payload match or scanner result never substitutes for proof.
