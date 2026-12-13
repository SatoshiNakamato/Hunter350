# Wordlist-driven discovery and Nuclei workflow

Use only for assets explicitly listed as in-scope by the relevant HackerOne program. The literal `target.com` in examples is a placeholder, not a target. The operator must derive `IN_SCOPE_HOST` from the current program asset inventory; do not substitute a discovered third-party host or an out-of-scope dependency.

## 1. Search-engine discovery query

For a program that explicitly lists `example.com` and permits passive search-engine reconnaissance, the query shape is:

```text
site:*.example.com ext:php
```

Replace `example.com` with the exact in-scope registrable domain. Search results are leads only. Confirm every hostname against the current program scope before any request.

## 2. Large local web-content wordlist

Hunter350 vendors SecLists' `raft-large-words.txt` at `resources/wordlists/raft-large-words.txt`. The upstream file currently contains **119,600 lines** (about 1.05 MB). The runtime now pages the combined large/common path dictionaries in batches of 500, carries a wordlist offset and content digest in the existing persistent surface cursor, and resumes after worker restarts. A changed dictionary digest resets the cursor so entries are not silently skipped. Each page remains a scope-bound candidate inventory; this pagination does not itself prove that every candidate has been actively requested or tested.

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

Broad Nuclei execution with no global tag exclusions. Use a locally reviewed template directory containing the checks permitted by the current program policy. This supports reviewed fuzzing, headless browser and OAST templates when their prerequisites are configured, without blindly running destructive or denial-of-service templates:

```bash
export H350_INTERACTSH_URL="https://interactsh.your-owned-domain.example"
nuclei -l historical_in_scope_urls.txt \
  -t ./approved_nuclei_templates \
  -severity info,low,medium,high,critical \
  -rl 1 -c 1 -bs 1 -retries 0 -timeout 8 \
  -headless -interactsh-url "$H350_INTERACTSH_URL" \
  -jsonl -o nuclei_reviewed_templates.jsonl
```

The directory must contain reviewed templates, not a blind copy of every upstream template. Review request methods, payload volume, callback destinations, redirects, authentication, and possible state changes before adding a template. Headless and OAST support are enabled in this command; OAST must point to infrastructure you control. Keep the runner's low request rate and honor every `Retry-After`. Do not run destructive, denial-of-service, brute-force, credential-theft, data-extraction, or out-of-scope templates. These are policy/safety gates, not arbitrary vulnerability-family exclusions.

Nuclei does not prove a finding by itself. Every match must be independently reproduced by a Hunter350 class-specific validator, bound to the exact current HackerOne scope reference, and supported by evidence of impact. Templates that need unsupported adapters remain leads rather than being silently represented as validated. Nuclei is not allowed to submit HackerOne reports.


## 6. Your supplied techniques added to the catalog

- Profile-name `{{7*7}}`: inert SSTI arithmetic signal, restricted to a researcher's own account and own rendered output. A result of `49` is a signal, not standalone proof of impact.
- Password-reset Host header: controlled origin-only check using a researcher-owned account and reserved invalid hostname. Inspect only the generated link hostname; never redeem, retain, or expose the token.
- Private-route `.css` suffix: controlled cache-header comparison on the researcher's own private page. Do not poison a shared cache or request another user's content.

These techniques are represented in `resources/payloads/payload_catalog.json`. Additional user payloads belong in `resources/payloads/custom_payloads.json` and must include class, expected observation, evidence requirements and safety notes.

## 7. Upstream collections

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
