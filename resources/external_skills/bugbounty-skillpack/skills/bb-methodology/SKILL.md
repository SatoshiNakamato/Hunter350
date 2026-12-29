---
name: bb-methodology
description: Use at session start or when lost on a bounty target.
---

# BUG BOUNTY METHODOLOGY: WORKFLOW + MINDSET

Hunting is not "find a bug" — it is "prove an attack scenario." Attacker with a goal, not a scanner.

## PART 0: PLATFORM & PROGRAM TRIAGE (before hunting)
Check the submission economics BEFORE burning hours — a perfect report is worthless if the target can't submit.
- Read the program page fully: pinned source commit (white-box), testing rate limits and required headers (e.g. bug-bounty identification headers), researcher-key request channels, previous-audits/known-issues doc. Later releases are usually out of scope until the page names them.
- White-box: clone and `git checkout` the EXACT pinned commit, then read the prior-findings/known-issues doc FIRST — known issues and their documented deferrals are out of scope, and "a working bypass of a listed fix" is usually explicitly IN scope. Search your candidate against that list before writing anything.
- For black-box APIs: probe unauthenticated route shape first (404 vs 401 tells you which endpoints exist), and stay under the documented rate limit.
- Reachability triage FIRST (5 requests, before any deep recon): curl AND headless-browser the main app + api./app. domains. Datacenter IPs get CloudFront 403 "The request could not be satisfied" on entire SaaS targets that look perfect on paper — if api. or app. doesn't resolve or 403s from the environment, drop the target or hand signup/manual probes to a residential/mobile IP (same WAF usually allows them); do not spend hours JS-analyzing an unreachable surface.
- Harvest internal API surface from asset URLs before touching the app: image-optimizer/CDN wrappers embed real API paths with IDs (e.g. image-optimizer.example.com/api/v1/optimize?url=...api/v3/projects/<id>/...) and webassets paths expose versioned bundles. These give endpoint maps and live resource IDs with zero auth.
- Pace probes: some WAFs (CloudFront) allow ~5 fast requests to an api. subdomain then block ALL traffic from the IP for a cooldown; keep recon ≤1 req/3-4s and treat sudden "all requests blocked" as cooldown, not a verdict.
- API keys pasted into a chat are burned: store them in an env file chmod 600, use them, and regenerate after the hunt — never reuse chat-exposed keys across sessions.
- Held findings decay: most platforms pay first-valid-report only, so an unsubmitted finding can be found by others. When a target can't submit yet (funds/KYC), keep the report paste-ready and re-check whether the code was fixed before filing.
- Deliver reports as paste-ready files split by form field (Title / Severity / Description / POC), and always send the file to the report owner in-chat — they submit from their own platform account (never ask for their password).

Rules of engagement (recommended for every program, no exceptions — see the repo's RULES.md):
- PAYMENT GUARD: if signup/trial activation demands a deposit or real credit card, STOP — never use a real card; skip the target. Gating discovered inside a trial (e.g. token minting requires Business tier) is product design, not a bug.
- KYC GUARD: fintech/identity documents = STOP.
- SUBMISSION HOLD: findings get verified (re-run PoC, check scope/ROE) and written as a paste-ready report, then HELD — never submit until a human explicitly approves the submission.
- AUTONOMOUS MODE (operator away): blockers that need a human action (email relay, dashboard click, browser session) → skip that track and rotate to another target; don't idle waiting.

Platform gates: see references/platform-gates.md. Sherlock = flat ~$250 deposit per submission (returned if valid, forfeited if invalid). HackenProof = per-program reputation gate (50–150 pts) + $5–10 fee, refunded if valid OR duplicate; profile completion gives ~80 free points. Immunefi/direct forms usually free, KYC at payout only.

## PART 1: MINDSET

### Daily Discipline
1. **Define**: "target [feature/domain] for [CIA impact]"
2. **Select**: 1-2 vuln classes
3. **Execute**: only those. No wandering.

### Thinking Domains
**Logic-error-first (default for feature-rich apps).** Most real bugs in apps with many features/integrations are logic errors, not memory/injection — automation cannot find state-machine inconsistencies, only reading the flow can. Hunt invariant-first: for each module state "what must ALWAYS be true" (debit == credit + order placed; fee never exceeds earned; total shares consistent; every depositor claim backed 1:1 or haircut pro-rata), then trace every code path that breaks it. Highest-yield invariant: **side-effect ORDER in functions that touch external systems** — pay-before-debit (crash window = free purchase from treasury), transfer-before-state-update (revert = permanent lockup), credit-before-confirm are the recurring shapes. Multi-module targets (lending + liquidation + swap + oracle feeds; onboarding + OTP + trading) maximize the number of state transitions to audit.
**Critical thinking**
- Trust boundaries: disabled frontend control → proxy; `user_role=user`→`admin`; `price=1000`→`1`; blocked `<script>`→`<img onerror=...>`
- Dev psychology: feature A authed → new sibling B probably not; complex flows → edge cases; `/api/v2/` exists → `/api/v1/` weaker auth?
- What-If: skip checkout → `/checkout/success`; skip 2FA → `/dashboard`; 10x coupon → race; `guid=` → `id=100` → IDOR

**Multi-perspective**
| Perspective | Check |
|---|---|
| Horizontal | User A's token + User B's ID → IDOR |
| Vertical | Regular user → `/admin/deleteUser` |
| Data flow | Hidden params: `debug=false`, `discount_rate` |
| Time/State | Races, post-delete session reuse |
| Client env | Mobile UA → legacy API, weaker auth |
| Business | "$ damage if this breaks?" |

**Tactical (pattern detection)**
- Naming anomaly (`userId`→`user_id`) = different dev, weaker security; same 403, different JSON = different backends; `200` + block body = WAF soft block (`bypass_403.sh`); prod/staging diff = debug headers; JS version diff = new endpoints; supply-chain CVEs; Stripe/Auth0 = webhook signature?

**Strategic**
- Asymmetry: defender patches all, you need one. Log "feels wrong" moments; investigate-later list.

**AI-assisted** — model as planner, live requests as proof. Decompose feature (actors, assets, trust boundaries); sibling paths; role matrix; "where would a tired dev skip a check?"; every suggestion = one reproducible HTTP experiment. Prompts: "10 likely trust-boundary mistakes here"; "sibling endpoints next?"

### Amateur vs Pro
| Phase | Amateur | Pro |
|---|---|---|
| Recon | Main domain only | Shadow IT, dev envs, all assets |
| Discovery | Look for errors | Design contradictions, logic flaws |
| Exploit | Give up when blocked | Build bypass payloads |
| Escalation | Report phenomenon | Chain to real harm (ATO) |
| Feasibility | Unrealistic conditions | Minimize prerequisites |
| Reporting | Facts only | Quantify business risk |
| Retest | Check old PoC | Analyze fix, find incomplete patches |

Routes: **A feature-based** (deep-dive a complex feature); **B vuln-based** ("I want IDOR" → sequential-ID endpoints).

Anti-patterns: program hopping (≥2 weeks/30h per program); tool-only hunting (automation = duplicates); rabbit hole (45 min/param); no goal.

## PART 2: WORKFLOW
Not linear: stuck → return to a previous phase; new API at phase 3 → phase 2; WAF at phase 4 → origin IP from phase 1.

### Phase 0: SESSION START
Define goal, select classes, execute. **Identity:** IDOR/BOLA/privesc need a session — load auth **once** at start (session header file); downstream tools send the headers; logs get a `session_id` hash.

Route selection:
| Signal | Wide | Deep |
|---|---|---|
| New program, day 1 | X | |
| Wildcard `*.target.com` | X | |
| Main webapp, >3 days | | X |
| Scope update | X | |
| Interesting subdomain | | X |
| IDOR/BOLA/auth hunting | | X (auth-aware) |

### Phase 1: RECON
Wide: `subdomain enum -> DNS -> probe -> ports -> tech`. Deep: `dorks -> JS -> params`.
| Find | Next action |
|---|---|
| Subdomains + tech | Phase 2 |
| Known software (WordPress, Jira) | CVEs + defaults immediately |
| Cloud resources (S3, Firebase) | Test permissions |
| 403 **or 200 + block page** | bypass-403 tooling (verdict bypassed/needs_review/blocked); 5 min all blocked → skip |
| Nothing after 5 min | Skip (5-minute rule) |

Command: `/recon target.com`. **After every recon (mandatory):** ingest leads into a lead board and route them to hunt tracks.

### Phase 2: MAPPING
- [ ] Map all endpoints (Burp sitemap + JS)
- [ ] Auth model (cookie, JWT, OAuth, SAML?)
- [ ] Business-critical flows (payment, reset, export)
- [ ] JS: hidden routes, secrets, logic
- [ ] Roles; note "weird" behaviors (naming, errors, timing)
| Find | Next action |
|---|---|
| Interesting JS | Taint analysis (Sink → Source) |
| OAuth/SAML | OAuth/SAML checklist |
| ID params | Phase 3, IDOR |
| Complex logic | Phase 3, BizLogic |
| postMessage | DOM analysis, postMessage-tracker |

### Phase 3: DISCOVERY
By input: ID param → IDOR; search/filter → SQLi; URL/webhook/PDF → SSRF; reflected text → XSS; upload → SVG XSS/shell/traversal; price/coupon → logic, race; login/2FA/reset → auth bypass; profile update → mass assignment; template editor → SSTI; else ffuf + error probing.
Error vs Blind: error (`{{7*7}}`) → 500s; time (`SLEEP(10)`); OOB (`interactsh`) → DNS; boolean (`1=1` vs `1=0`) → length diff.
| Find | Next action |
|---|---|
| Low-impact (redirect, self-XSS) | Chain — find connector gadget |
| Confirmed vuln | Phase 4 |
| WAF/CSP/403, soft-block 200 | bypass-403 → WAF encoder; upload → multipart mutator; 5 min, kill |
| Known CVE | 1-day workflow |
| Nothing after 20 min | Rotate |

### Phase 4: PROVE & ESCALATE
```
XSS: steal cookie -> hijack; HttpOnly -> force email change via XHR -> ATO; self-XSS -> CSRF trigger
IDOR: read PII -> scrape, show scale; change email/password -> ATO; UUID -> find leak source
SSRF: DNS only -> try cloud metadata; 169.254.169.254 -> keys -> RCE; internal ports -> Redis/K8s
SQLi: error -> extract data; INTO OUTFILE -> shell; blind -> boolean/time
Redirect: OAuth flow -> token theft; javascript: -> XSS
Blocked -> bypass (WAF/CSP/sanitizer/2FA); else find connector gadget
```
Prove: 0-1 clicks? all users or one role? business $ impact?

### Phase 5: VALIDATE & REPORT
Gate: 7-Question validation gate (see triage-validation) — all pass → write; fail → KILL; borderline → deeper triage.
Report: platform format; title `[Bug Class] in [Endpoint] allows [role] to [impact]`; impact-first; exact HTTP requests; <600 words; CVSS matching impact.
After: escalate further (A→B); re-test fixes for bypass; record lessons.

## PART 3: NAVIGATION & TIMING
| Stuck because... | Go to |
|---|---|
| No subdomains | Phase 1: dorks, other sources |
| Unknown target | Phase 2: map app, JS, auth |
| Nothing works | Phase 3: switch vuln class |
| Low-impact bug | Phase 4: escalate / chain |
| WAF/CSP/403 | bypass-403 → kill at 5 min |
| 45 min on a param | STOP, next endpoint |
| New API mid-test | Phase 2: map first |
| Found one bug | A→B: hunt siblings |

20-min clock: no progress → rotate endpoint → subdomain → vuln class → target; 2+ weeks none → switch program.

### Tool routing by phase
| Phase | Tools |
|---|---|
| Subdomains | subfinder → amass → puredns → httpx |
| URLs | gau + waymore → katana → uro |
| JS | jsluice + mantra + trufflehog --only-verified |
| JS quick-scan (no tooling) | download the chunk list from the page source, grep secrets/endpoints — but first confirm the domain hosts an APP: Next.js chunks on a marketing site yield nothing; if the product/app domains (api./my./app.) don't resolve from your environment, the surface is edge-blocked and no amount of JS analysis recovers it |
| Ports | naabu (wide) → rustscan (deep) |
| Scan | nuclei -tags cve then -tags takeover |
| Params | arjun + paramspider |
| GraphQL | graphql_audit.sh <url> |
| CI/CD | cicd_scanner.sh owner/repo |
| Fuzz | ffuf -ac + cewl wordlist |
| XSS | kxss → dalfox |
| SQLi | ghauri |
| SSRF | interactsh-client |
| WAF | wafw00f → bypass_403.sh → waf_encoder.py |
| Upload | multipart_mutator.py |
| Takeover | takeover_scanner.sh / subzy |
| Cloud | cloud_recon.sh + aws CLI |
| Secrets | secrets_hunter.sh / trufflehog |

- [ ] Lead board reviewed — leads still new/stale?
- [ ] Save Burp projects; record weird behaviors (gadgets); note failed attempts; mark killed leads

---
> Attribution: sumber awarexone/Agentic-Bug-Hunter @ skills/bb-methodology, lisensi MIT (authorized testing only).
