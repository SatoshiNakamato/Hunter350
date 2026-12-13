# Wordlist-driven discovery and Nuclei workflow

Use only for assets explicitly listed as in-scope by the relevant HackerOne program. The literal `target.com` in examples is a placeholder, not a target. The operator must derive `IN_SCOPE_HOST` from the current program asset inventory; do not substitute a discovered third-party host or an out-of-scope dependency.

## 1. Search-engine discovery query

For a program that explicitly lists `example.com` and permits passive search-engine reconnaissance, the query shape is:

```text
site:*.example.com ext:php
```

Replace `example.com` with the exact in-scope registrable domain. Search results are leads only. Confirm every hostname against the current program scope before any request.

## 2. Historical URL collection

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

## 3. Probe candidate URLs with httpx

```bash
httpx -l historical_in_scope_urls.txt -silent -follow-redirects=false \
  -rate-limit 1 -threads 1 -timeout 8 -retries 0 \
  -status-code -title -tech-detect \
  -o httpx_in_scope_inventory.txt
```

Do not enable redirect following for scope discovery. A redirect destination is a separate scope decision. Use the output as inventory; it is not proof of a vulnerability.

## 4. Nuclei templates: update, inspect, then run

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

Conservative first pass against the already scope-filtered URL list:

```bash
nuclei -l historical_in_scope_urls.txt \
  -tags misconfig,exposure,cors,redirect \
  -severity info,low,medium,high,critical \
  -rl 1 -c 1 -bs 1 -retries 0 -timeout 8 \
  -exclude-tags dos,fuzz,intrusive,bruteforce \
  -no-interactsh -jsonl -o nuclei_reviewed_templates.jsonl
```

Run a vulnerability-family template only after reviewing its exact YAML, request methods, payloads, redirects, interaction requirements and potential side effects. For example, a reviewed, non-destructive template file can be run explicitly:

```bash
nuclei -l historical_in_scope_urls.txt \
  -t /path/to/reviewed-template.yaml \
  -rl 1 -c 1 -bs 1 -retries 0 -timeout 8 \
  -no-interactsh -jsonl -o nuclei_single_template.jsonl
```

Do not use `-t fuzzing-templates` as a blanket command. Template tags and folder names do not guarantee safe behavior. Exclude destructive/DoS, brute-force, intrusive, credential theft, data extraction, and out-of-scope checks. Nuclei findings remain leads until Hunter350 independently validates evidence and binds it to the exact scope reference. Nuclei is not allowed to submit HackerOne reports.

## 5. Your supplied techniques added to the catalog

- Profile-name `{{7*7}}`: inert SSTI arithmetic signal, restricted to a researcher's own account and own rendered output. A result of `49` is a signal, not standalone proof of impact.
- Password-reset Host header: controlled origin-only check using a researcher-owned account and reserved invalid hostname. Inspect only the generated link hostname; never redeem, retain, or expose the token.
- Private-route `.css` suffix: controlled cache-header comparison on the researcher's own private page. Do not poison a shared cache or request another user's content.

These techniques are represented in `resources/payloads/payload_catalog.json`. Additional user payloads belong in `resources/payloads/custom_payloads.json` and must include class, expected observation, evidence requirements and safety notes.

## 6. Upstream collections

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
