---
name: bug-chaining
description: Use when a low/medium finding could chain to Critical.
---

# BUG CHAINING — Low → Critical Playbook

Single-bug reports get triaged; chains get paid.

**The only question:** "Can I connect A to B for real harm (ATO, money, PII, RCE) impossible with either alone?" No PoC-backed YES → escalate or move on.

## 10-QUESTION FILTER (before >30 min)
```
Q1. Cross-user impact? (IDOR/BOLA)
Q2. Cross-tenant? (SaaS multiplier)
Q3. Leaks credentials/tokens? (cloud/admin)
Q4. Pre-auth?
Q5. 0-click?
Q6. Persistent (stored)?
Q7. Internal/cloud-metadata? (SSRF chain)
Q8. Source/config read?
Q9. Leads to RCE/SQLi/admin?
Q10. Mass-exploitable?
```
3+ YES → report. 1-2 → escalate (find gadget). 0 → kill.

## 15 PROVEN CHAIN PATTERNS

**A — Source disclosure → flood** ($5K–$50K): `.git/HEAD`=`ref: refs/heads/main`, `.js.map`, S3. Pull source; grep SQL/commands/secrets/JWT keys/endpoints; test live.

**B — Takeover → cookie/CSP/OAuth → ATO** ($5K–$25K; alone ~$200): dangling CNAME → register. Cookies `domain=`? CSP? redirect_uri? Else kill.

**C — Redirect → OAuth theft → ATO** ($5K–$15K; alone $0–200): `redirect=`/`next=`; if target is a redirect_uri: `/oauth/authorize?redirect_uri=https://target.com/redirect?to=evil.com` → ATO. Variants: wildcard subdomain; `target.com.evil.com` suffix.

**D — SSRF → metadata → creds → S3** ($10K–$50K; alone $200–500): `169.254.169.254/latest/meta-data/` → IAM creds → `aws s3 ls` → source. IMDSv2 needs PUT; GCP `Metadata-Flavor: Google`; Azure `Metadata: true`. Pivot: `:6379` Redis→RCE; `:9200`; `:8200`.

**E — IDOR + mass assignment** ($5K–$20K): IDOR + PUT/PATCH accepts `role` → `PATCH /api/users/{victim_id} {"role":"admin"}`. Params: `isAdmin`, `credit`, `verified`, `balance`.

**F — Upload → admin XSS → CSRF → plugin → RCE** ($15K–$50K): blind XSS steals CSRF+session → plugin POST → exec. Try `.svg` `.xml` `.pdf` `.docx` polyglot, CSV injection.

**G — Cache poisoning → XSS → mass theft** (PayPal $18,900): unkeyed header reflects → XSS → cached. Variants: fat GET, query stripping.

**H — Smuggling → cache → ATO** ($5K–$15K): CL.TE/TE.CL desync → smuggled prefix poisons next response. Test: malformed `TE: chunked`, backend-only 400s.

**I — JWT alg confusion → tenant ATO** ($5K–$20K): RS256 → HS256 with server PUBLIC key; modify `user_id`/`role`. `alg=none`; kid traversal; `hashcat -m 16500`.

**J — GraphQL node bypass → IDOR** ($3K–$15K): REST protected, `node(id:"AdminUser:123")` resolves it. Batch = OTP brute bypass.

**K — Race on coupon** ($3K–$10K): N parallel requests (single-packet) → duplicate application → stacks → negative price. Turbo Intruder.

**L — XXE in SAML → AWS keys** ($10K–$50K): XXE → `~/.aws/credentials` → Pattern D. Also SVG DOCTYPE, DOCX rels, SOAP.

**M — Self-XSS → CSRF → stored XSS** ($2K–$8K): CSRF sets victim's field to your payload → ATO.

**N — Subdomain CVE → shared-cookie lateral** ($3K–$15K): CVE RCE → `domain=.target.com` cookie → ATO. Own test accounts only.

**O — Dependency confusion → build RCE** ($5K–$25K): internal names → register on npm → agent runs code → exfil env. STOP at RCE.

## CONDITIONAL CHAIN TABLE
| Finding | Gadget | Result | Tier |
|---|---|---|---|
| Open redirect | OAuth redirect_uri → code theft | ATO | Critical |
| Clickjacking | sensitive action PoC | Action | Medium |
| CORS wildcard | credentialed request | PII exfil | High |
| CSRF | transfer/email change/delete | State change | High |
| Rate limit bypass | OTP/reset brute success | Auth bypass | Med/High |
| SSRF (DNS) | internal service + data | Info/RCE | Medium |
| Host header injection | reset email uses host | ATO | High |
| Prompt injection | reads other user's data | IDOR | High |
| S3 listing | JS bundles with keys | Secret leak | Med/High |
| Self-XSS | CSRF on victim | Stored XSS | Medium |
| Subdomain takeover | OAuth redirect_uri | ATO | Critical |
| GraphQL introspection | bypass mutation / node() IDOR | Data access | High |
| Reflected XSS (logout) | CSRF on session | XSS → ATO | High |

## ESCALATION LADDERS
```
XSS: alert(1)=proof | cookie readable | steal session | force action (ATO) | blind -> admin session
SSRF: ping $200 | OOB $500 | internal port $1-3K | metadata creds $5-15K | used $15-50K
IDOR: own=no | other | all | write (Crit) | tenant pivot (Crit)
SQLi: error | boolean | extract | bypass (Crit) | OUTFILE shell | xp_cmdshell
Auth: brute OTP | token reuse | host-header token (ATO) | 0-click (Crit) | mass ATO
```

## PAYOUT TIERS
- **S ($20K–$50K):** pre-auth RCE prod/VPN/SSO; dep confusion → build RCE; 0-click ATO (SAML); GraphQL auth bypass all tenants; SSRF → cross-account; smuggling; supply chain.
- **A ($10K–$20K):** cache poisoning; SSTI → RCE; upload → RCE (polyglot, ZIP slip); XXE → cloud creds; JWT confusion; payment race.
- **B ($1K–$10K):** IDOR mass PII; takeover → ATO chain; mass assignment privesc; redirect → OAuth ATO; self-XSS chain; CORS PII exfil.

## WORKFLOW
1. **Classify:** low → chain table, 20 min gadget hunt, else park. Medium → ladder, 45 min/level, then filter. High → report now.
2. **Gadget:** XSS low page → admin loader; blind SSRF → internal redirect chain; redirect → redirect_uri; IDOR read → write endpoint; assignment → role endpoint; takeover → `domain=` cookie; self-XSS → CSRF.
3. **Prove end-to-end first:**
```
1. Setup: [accounts, preconditions]
2. [request → response showing A]
3. [A output feeds B]
4. [B output = impact]
```
Can't write it as a real HTTP request → not proven → don't submit.
4. Re-run the filter on the whole chain; each YES raises the tier.

## IMPACT RULES
- Do: numbers ("~12M users"); worst-case demonstrated; CIA.
- Never: "Could potentially allow..." / "An attacker might..." / "Under certain conditions...".
- Template: `An attacker can [IMPACT] via [ENDPOINT] by [METHOD], demonstrated on [ACCOUNT_ID]. [N] users affected. Requires [no auth / free / paid].`

## CVSS MULTIPLIERS
| Chain outcome | Score | Vectors |
|---|---|---|
| ATO 0-click | 9.0–9.8 | AV:N AC:L PR:N UI:N S:U C:H I:H |
| ATO victim click | 8.0–8.8 | same, UI:R |
| Tenant pivot | 9.1 | PR:L S:C C:H I:H |
| RCE pre-auth | 9.8 | AV:N AC:L PR:N UI:N C:H I:H A:H |
| Cloud creds cross-account | 9.1–9.8 | S:C C:H I:H A:H |
| Admin bypass | 9.0 | AV:N AC:L PR:N S:U C:H I:H |
| Mass PII | 7.5–8.5 | PR:L C:H |
S:C (pivot out of the component) = payout multiplier.

## THE 30-MINUTE CHAIN CLOCK
```
0:00 candidate | 0:05 filter | 0:10 pattern A–O | 0:20 gadget
0:25 PoC steps | 0:30 proven → report | not proven → park
```

## RED FLAGS
Self-XSS + "if attacker could trick..." / CORS + "with credentials=true..." / SSRF DNS + "could access internal" / redirect + "phishing" / rate-limit + "brute force" / "admin can do X" / local-binary chain / 4+ preconditions — prove it or kill it.

## ANTI-PATTERNS
Separate bugs reported as one chain (two payouts lost); no end-to-end PoC; overclaiming social-engineering as "0-click"; steps without response bodies; reporting before the chain works.

## CHAIN STARTERS BY SURFACE
| Testing... | Chain via |
|---|---|
| Password reset | Host header → ATO (S) |
| OAuth callback | Redirect → code theft (C) |
| Upload | SVG XSS → admin (F) |
| URL/webhook | SSRF → creds (D) |
| ID param | IDOR + mass assign (E) |
| XML/SAML | XXE → creds (L) |
| CNAME | Takeover (B) |
| JWT | Alg confusion (I) |
| GraphQL | node() (J) |
| Coupon/payment | Race (K) |
| JS-heavy | Source map → A |
| npm/pip | Internal name → O |
| Cache | Unkeyed headers → G |
| Proxy | Smuggling → H |
| Self-XSS | + CSRF → M |
| Old CVE | + cookie scope → N |

---
> Attribution: sumber awarexone/Agentic-Bug-Hunter @ skills/bug-chaining, lisensi MIT (authorized testing only).
