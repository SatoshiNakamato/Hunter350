# Wickr Public Bug Bounty Program — operator-supplied policy snapshot

- Program: Wickr
- Program page: https://hackerone.com/wickr
- Guidelines last updated: 2026-12-09 (as shown in the supplied program page)
- Rewards summary last updated: 2026-08-24
- This policy text was supplied directly by the operator on 2026-12-26.
- The asset table supplied with it says “View changes (Last updated on December 1, 2021)”. See `assets.md` for the full asset inventory and `scope.json` for the limited machine-readable web scope.

## Program purpose and authorization

The program accepts technical security vulnerabilities in Wickr software. Research must stay within the published scope and rules below. Do not infer authorization for any hostname, endpoint, service, product component, or environment not explicitly listed in the supplied scope.

## General rules

- Social engineering is prohibited, including phishing, vishing, and smishing.
- Do not conduct post-exploitation, including modification or destruction of data, or interruption or degradation of Wickr services.
- Testing must never affect service availability, disrupt or compromise data that is not yours, violate law, or violate Wickr's Terms of Service.
- Only interact with accounts you own or accounts granted by the program team.
- Do not test or target common Wickr email aliases such as support@, sales@, info@, or similar aliases because of disruption risk.
- Help Wickr identify test networks by using email addresses and network names that begin or end with “H1”. This is a program instruction, not permission to create accounts or contact users outside the authorized process.
- Include this User-Agent format in applicable requests: `wickrvrpresearcher_iNeed2p`. The literal placeholder must not be sent. The operator supplied HackerOne username is `iNeed2p`; the required User-Agent value is therefore `wickrvrpresearcher_iNeed2p`. The worker must use this exact value on applicable requests.
- Scanners must not send more than five requests per second to any particular asset. Use a lower conservative rate; stop on throttling, instability, or unexpected impact.
- Do not use third-party sites for blind XSS, SSRF, or other callback testing. Use only callback domains and infrastructure explicitly owned and controlled by the researcher.
- Do not publicly or privately share findings, details, or descriptions with any party without Wickr's explicit authorization.
- Provide detailed, reproducible evidence. Submit one vulnerability per report unless chaining is needed to demonstrate impact. Duplicates are awarded only to the first fully reproducible report; multiple symptoms caused by one underlying issue receive one bounty.

## Scope inventory

The supplied scope table contains three Domain entries and eleven “Other” entries. The exact inventory is in `assets.md`. The current loader supports only URL, DOMAIN, and WILDCARD network assets. Therefore only the three explicit Domain rows are represented in `scope.json`; the “Other” product entries are retained as scope references but are not converted into guessed hosts, URLs, API endpoints, package download URLs, or live targets.

- `admin.wickr.com`: Domain, Critical maximum severity, bounty eligible.
- `www.wickr.com`: Domain, Critical maximum severity, bounty ineligible.
- `support.wickr.com`: Domain, no severity, ineligible and explicitly out of scope.

The two in-scope web domains are exact domain entries. No wildcard or sibling subdomain authorization is implied. The support host is recorded as a denied asset and must never be contacted.

The “Wickr Pro/Wickr Me (all related technical components)” and named Windows, OS X, Linux, iOS, and Android entries are Other-type assets. They are not directly actionable by the current network-scope loader. Research about those products may be retained as offline research only; no app download, installation, device interaction, API probing, or live testing is authorized by this folder until the program owner supplies a safe, explicit test procedure and the toolchain can represent it without guessing.

## Out-of-scope vulnerability classes

- Clickjacking on pages with no sensitive actions.
- Unauthenticated logout/login CSRF.
- Missing SPF, DKIM, or DMARC records.
- Attacks requiring MITM or physical access to a user's device.
- Vulnerabilities relying on deprecated client or browser versions.
- Security issues on test environments without direct customer or service impact.
- Previously known vulnerable libraries without a working proof of concept.
- CSV injection without demonstrating a vulnerability.
- Missing SSL/TLS best practices alone.
- Any activity that could lead to service disruption, including DoS.
- Content spoofing or text injection without an attack vector or ability to modify HTML/CSS.
- Lack of a client logout option in SSO mode.
- Zero-days or CVEs publicly disclosed within the past 30 days.
- Operational-security issues such as leaked employee passwords or business documents are not bounty-eligible (the supplied policy says these may receive reputation points and/or swag only).

## Rewards and impact guidance

Rewards are based on demonstrated impact, not CVSS alone. The supplied policy notes Wickr's defense-in-depth design and untrusted-server model; some issues that might be rated high or critical elsewhere may have lower severity because of compensating controls. Higher rewards require direct impact to secure messaging. Administrative-console issues and issues realistically affecting only availability may receive lower severity and rewards. A $100,000 bounty may be awarded for attacks compromising confidentiality or integrity of user messages. Rewards remain at Wickr's discretion.

## Eligibility restrictions

The supplied policy says participants must not be residents of, or submit from, countries subject to US export sanctions or trade restrictions, and must not be employed by Amazon, Wickr, Inc., or their subsidiaries, nor be an immediate family member of such an employee. The operator must independently confirm eligibility; the worker must not infer it.

## Safe harbor and disclosure

Wickr adopts Disclose.io Core Terms subject to the program policy. This does not override any program restriction. Do not disclose findings without Wickr's explicit authorization. The worker may prepare evidence for operator review, but must not submit reports automatically.

## Fail-closed rules

If current policy or scope cannot be confirmed, the supplied policy conflicts with a later official update, the required User-Agent is not configured, eligibility is uncertain, or an asset cannot be represented exactly, pause target-facing activity. The stricter restriction prevails. This is a snapshot of the operator-supplied page, not a live policy feed.
