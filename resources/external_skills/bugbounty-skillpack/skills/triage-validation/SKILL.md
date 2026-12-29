---
name: triage-validation
description: Use before writing any bug report — validation gates.
---

# TRIAGE & VALIDATION

One wrong answer = STOP. Kill it. Move on.

> "N/A hurts your validity ratio. Informative is neutral. Only submit what passes all questions."

## THE QUESTION GATE

Ask IN ORDER. One wrong answer = STOP immediately.

### Q1: Can an attacker use this RIGHT NOW, step by step?

```
1. Setup:   I need [own account / another user's ID / no account]
2. Request: [exact HTTP method, URL, headers, body — copy-paste ready]
3. Result:  I can [read / modify / delete] [exact data shown in response]
4. Impact:  The real-world consequence is [account takeover / PII read / money stolen]
5. Cost:    Time: [X minutes], Capital: [$0 / $X subscription required]
```

**If you CANNOT write step 2 as a real HTTP request → KILL IT.**

### Q2: Is the impact on the program's accepted impact list?

Go to the program page. Find "Vulnerability Types" or "Out of Scope."

Common tiers:
- **Critical**: Any-user ATO without interaction, RCE, SQLi with data exfil, admin auth bypass
- **High**: Mass PII exfil, privilege escalation, internal SSRF with data, stored XSS all users
- **Medium**: IDOR on specific user non-critical data, XSS on sensitive page requiring click
- **Low**: Non-sensitive info disclosure, clickjacking with PoC

**If your bug maps to a listed exclusion → KILL IT.**

### Q3: Is the root cause in an in-scope asset?

- Vulnerable domain is on the in-scope list (not `*.internal.target.com`)
- It's a production asset (not staging/dev unless explicitly in scope)
- It's not a third-party service the company just uses (not Stripe, Salesforce, Google Auth)

**If out-of-scope → KILL IT.**

### Q4: Does it require privileged access that an attacker can't realistically get?

- "Admin can do X" = centralization risk = **KILL IT** (on 99% of programs)
- "Non-admin can do X that only admin should do" = valid
- "Requires physical access / MFA device" = usually invalid
- "Requires compromised victim account to work" = questionable, low severity at best

### Q5: Is this already known or accepted behavior?

1. Program's HackerOne/Bugcrowd disclosed reports: Ctrl+F endpoint name + bug class
2. GitHub issues on target repo: `is:issue label:security ENDPOINT_NAME`
3. Changelog — does it mention this behavior?
4. API docs / design docs — is it documented as intended?

**If acknowledged/design decision → KILL IT.**

### Q6: Can you prove impact beyond "technically possible"?

- XSS → show actual cookie theft or session hijack, not just `alert(1)` or `alert(document.domain)`
- SSRF → hit an internal endpoint that returns data, not just DNS ping
- SQLi → show actual data exfil from a real table, not just error message
- IDOR → show actual other-user's data in response, not just a 200 status code

**If you can only show "technically possible" → DOWNGRADE severity, not kill.**

### Q7: Is this a known-invalid bug class?

Check the NEVER SUBMIT list below. If it's on this list without a chain → **KILL IT.**

### Q8: Identity check — which session found this, and does it survive?

For any finding made under an authenticated hunt:

```
1. Session ID:        [session hash from audit log]
2. Identity:          [low-priv user A / high-priv user B / API key / etc.]
3. Anonymous repro:   Does the same request work with NO auth header?
4. Cross-identity:    Does it work under session B with the same data scope?
5. Stale-cred repro:  Does a logged-out / expired session still get the data?
```

Why this matters:
- **IDOR / BOLA**: must work with session A reading session B's data — if it only works with no auth, that's "missing auth" not IDOR (different bug, different severity).
- **Priv-esc**: must work with low-priv session reading high-priv data — if both sessions can already see it, no bug.
- **Auth bypass**: must work *without* a valid session — if it stops working when you log out, you've found a permissions issue, not a bypass.
- **Always check both directions**: a finding that only reproduces under one identity is often a real, scoped permission boundary, not a vuln.

Re-run the request under each identity and confirm the bug holds before writing the report. This is the most common reason "confirmed IDOR" findings come back as N/A. If you cannot answer the identity questions, treat the finding as unproven.

## PRE-SUBMISSION GATES

Run in sequence. ALL must PASS.

### Gate 0: Reality Check (30 seconds)
```
[ ] Bug is REAL — confirmed with actual HTTP requests, not code reading alone
[ ] Bug is IN SCOPE — checked program scope page explicitly
[ ] Reproducible from scratch — can reproduce starting from fresh session
[ ] Evidence ready — screenshot, response body, or video
```

### Gate 0b: Smart-Contract PoC Authenticity (on-chain programs)
```
[ ] PoC test file IMPORTS the real contract from the repo — grep the test for
    `import ... <TargetContract>.sol`; a `Mock<Something>` or "Simplified" contract
    copied into the test proves the MOCK's logic, not the deployed contract
[ ] Re-ran the tests yourself (forge test) — never accept another agent's PASS log;
    re-run and count pass/fail per test, not the report's summary line
[ ] Read the REAL function in the repo — confirm the vulnerable statement the mock
    demonstrates actually exists in production code (mocks silently diverge)
```

### Gate 0c: On-Chain Scope List (decisive, run BEFORE writing any report)
```
[ ] Root-cause contract name appears verbatim in the program's "Contracts in Scope"
    list (not just "referenced by" or "reached through" an in-scope contract)
[ ] Checked the OOS text for the reach-through clause — most web3 contests state
    root-cause-in-out-of-scope-contract is excluded EVEN via in-scope entry points
[ ] Checked protocol-specific OOS carve-outs — some explicitly exempt admin-set
    parameter issues while allowing the underlying missing-validation claim; quote
    their own carve-out text when it supports the finding
```

### Gate 0c-b: On-Chain Event Evidence (when the report leans on decoded logs)
```
[ ] Re-verify every decoded field against a pure on-chain function or event topic
    before citing numbers — Solidity scalars are RIGHT-aligned in 32-byte words
    (read the LAST bytes of the word, `int(words[2][:8])` always yields 0 for uint32)
[ ] Cross-check pairs the claim rests on by brute-forcing the pure recomputation
    (e.g. outpointKey = keccak256(abi.encode(txid, vout)) — match it against the
    emitted topic for every event; 0 unmatched = decode proven, not guessed)
[ ] Byte order: reverse BYTES not hex characters (`bytes.fromhex(raw)[::-1].hex()`);
    mempool.space and explorers take the human txid, ABI logs often store the raw one
[ ] A wrong decode that still "resolves" every row (every tx has a vout 0) is
    invisible in coverage counts — re-resolve affected rows and recompute ALL
    aggregate numbers before keeping them in the report
[ ] Attached scripts must match the report's story (same endpoint, same method);
    drop scripts that didn't produce the attached data — a triager reading two
    stories stops trusting the evidence
[ ] Every explorer-verifiable claim: include the FULL tx hash, block, and the full
    key/hash value the triager can match in one minute — never a truncated value
    the reader must reconstruct
```

### Gate 0d: Account-Free API Submission (endpoint with no account = POST is irreversible)
```
[ ] Fetch the OpenAPI schema FIRST and validate the payload locally (field set,
    types, no maxLength exceeded) WITHOUT sending — check `servers[].url` for the
    exact POST domain; never guess the host
[ ] Payload size: keep attachments to ~10-20 KB (report + the scripts that produced
    the evidence + the table rows that carry the claims, offer the rest on request)
    — oversized bodies bounce on default server limits and the POST cannot repeat
[ ] Scan the ENTIRE payload for secrets, API keys, tokened URLs, internal paths,
    and speculation about who the actor is — one scan, whole file, before send
[ ] Human approval on the FINAL payload before POST — show the actual file, not a
    paraphrase; save a timestamped copy of the payload and the response/UUID
[ ] Check the follow-up channel BEFORE submitting (is there a follow-up endpoint?
    a public security email? or is replyTo the only channel?) — if replyTo is the
    only channel, terms/confidentiality/opening messages go OUT from that mailbox
    AFTER the reference UUID exists, and future contact waits for their ack email
```

### Gate 0e: Quantitative Claim Re-derivation (numeric/oracle/price findings)
```
[ ] Re-derive EVERY number in the claim from the raw sample data yourself — never
    carry forward an earlier round's summary numbers; a prior round's arithmetic
    can be wrong (a "large one-directional deviation" claim was actually 100x
    smaller and bidirectional when recomputed from raw samples)
[ ] Compute deviation size AND direction per sample: consistent ONE-direction
    deviation = potential bug; small BIDIRECTIONAL deviation around a reference =
    smoothing/design behavior, not a bug
[ ] Quote verbatim the docs sentence that DEFINES the property you claim is
    violated — if the docs describe the observed behavior (e.g. "smoothed to
    resist short-term wicks"), the finding is INFO-by-design, kill it
[ ] Cross-check the buggy value against its expected SOURCE (e.g. mark vs oracle
    price, not mark vs BBO alone) — a constant lag to the true source proves
    intended behavior even when the surface comparison looks anomalous
```

### Gate 0f: Access-Control Token Enforcement (share/scope tokens, signed URLs)
When the finding is "a token/URL grants access it shouldn't" (share links, scope
params like `?scope=...`, signed URLs, embedded invite tokens):
```
[ ] Test the QUARTET before claiming anything: valid token / no token /
    garbage token / anonymous+target-belonging-to-someone-else — a token that
    changes NOTHING between these states is not an access control, and the
    finding is "token not enforced", not "token grants access"
[ ] Check whether the resource is PUBLIC-BY-DESIGN first: if the underlying
    data (repo, PR, comment) is already public, unauthenticated review pages
    are usually a design decision, not a leak — find data that is NOT already
    public before calling it a disclosure
[ ] SPA pages return an IDENTICAL HTML shell for every state (200 everywhere,
    same byte count) — curl cannot see the outcome; render with Playwright
    (headless chromium + wait ~8-10s) and read body text / final URL redirect
    (login wall vs. real content) to learn the truth
[ ] Use the app's OWN error surface as the boundary oracle: "Review is
    unavailable, sign in to check access" style messages that fire uniformly
    for nonexistent/forbidden targets mean no enumeration oracle exists —
    report the confirmed exposure only, not "could be enumerated"
[ ] Extract live test targets from the product's own public artifacts (bot
    comments on public repos carry the token + full URL) instead of guessing
    URL shapes — one public artifact gives both the token and the path format
```
If the token turns out to be decorative on public data and everything else
denies uniformly, the ceiling is Low/informational — apply the EV rule before
spending a submission on it.

### Gate 1: Impact Validation (2 minutes)
```
[ ] Can answer: "What can attacker DO that they couldn't before?"
[ ] Answer is more than "see non-sensitive data" (unless program pays for info disclosure)
[ ] Real victim: another user's data, company's data, financial loss
[ ] Not relying on victim doing something unlikely
```

### Gate 2: Deduplication Check (5 minutes)
```
[ ] Searched HackerOne Hacktivity for this program + similar bug title/endpoint
[ ] Searched GitHub issues for target repo
[ ] Read most recent 5 disclosed reports for this program
[ ] Not a "known issue" in their changelog or public docs
[ ] Google: "TARGET_NAME ENDPOINT_NAME bug bounty"
```

### Gate 3: Report Quality (10 minutes)
```
[ ] Title: [Bug Class] in [Endpoint] allows [actor] to [impact]
[ ] Steps to Reproduce: copy-pasteable HTTP request
[ ] Evidence: screenshot/video of actual impact (not just 200 status)
[ ] Severity: matches CVSS 3.1 score AND program's severity definitions
[ ] Remediation: 1-2 sentences of concrete fix
[ ] NEVER used "could potentially" or "may allow"
```

## NEVER SUBMIT LIST

Submitting these destroys your validity ratio:

```
Missing CSP / HSTS / security headers
Missing SPF / DKIM / DMARC
GraphQL introspection alone (no auth bypass, no IDOR demonstrated)
Banner / version disclosure without working CVE exploit
Clickjacking on non-sensitive pages (no sensitive action PoC)
Tabnabbing
CSV injection (no actual code execution shown)
CORS wildcard (*) without credential exfil proof of concept
Logout CSRF
Self-XSS (only exploits own account)
Open redirect alone (no ATO or OAuth theft chain)
OAuth client_secret in mobile app (known, expected)
SSRF DNS callback only (no internal service access or data)
Host header injection alone (no password reset poisoning PoC)
Rate limit on non-critical forms (search, contact, login with Cloudflare)
Session not invalidated on logout
Concurrent sessions
Internal IP in error message
Mixed content
SSL weak ciphers
Missing HttpOnly / Secure cookie flags alone
Broken external links
Autocomplete on password fields
Pre-account takeover (usually — very specific conditions required)
```

## COMMON N/A CLASSES — KILL SIGNALS

These pass basic gut-check but consistently come back N/A:

| Finding | Why it N/As | Kill signal — if you see this, stop |
|---|---|---|
| Reflected XSS | CSP blocks execution; sandbox context; no session access | Dalfox found `alert(1)` but no cookie in response; CSP header present |
| SSRF — DNS callback only | No internal data reached; programs require HTTP response with data | Interactsh got DNS ping but no HTTP reply with internal content |
| IDOR — own data only | Attacker == victim; no cross-account access proven | User ID in response matches your own test account |
| SQLi — error message only | WAF filtered or error is cosmetic; no data exfiltrated | Got DB error string but no actual table rows returned |
| CORS wildcard `*` | `*` blocks `withCredentials`; no PII actually exfiltrated | `Access-Control-Allow-Credentials: true` absent; credentialed request returns 403 |
| Rate limit missing — non-sensitive endpoint | Program only pays on auth/payment/OTP surfaces | Endpoint handles search, contact form, or sits behind Cloudflare |
| Nuclei `info` template match | Version detection, not exploitation | Template severity is `info`; no CVE PoC executed |
| MFA rate limit (no lockout) | Impact depends on OTP brute-force succeeding — it usually doesn't | 15 requests returned 200 but no OTP code was accepted |
| Open redirect alone | Redirect is informational without token theft chain | No OAuth `redirect_uri` parameter; no auth code or token in the redirected URL |
| Auth bypass — admin precondition | Requires compromised admin to trigger | "Admin can do X on behalf of user" — attacker must already be admin |
| XSS via `alert(document.domain)` | Not proof of session theft | PoC shows domain popup only; no `document.cookie` exfil |
| SAML metadata exposed | Disclosure only | No private key or signing cert extracted |

**Decision rule:** if your finding matches a kill signal → classify as `[INFORMATIONAL]`, do **not** run validation, move on.

## CONDITIONALLY VALID — CHAIN REQUIRED

Build the chain first, prove it works end to end, THEN report.

| Standalone Finding | Chain Required | Valid Result |
|---|---|---|
| Open redirect | + OAuth redirect_uri → auth code theft | ATO (Critical) |
| Clickjacking | + sensitive action + working PoC | Medium |
| CORS wildcard | + credentialed request exfils user PII | High |
| CSRF | + sensitive action (transfer funds, change email, delete account) | High |
| Rate limit bypass | + OTP/reset token brute force succeeds | Medium/High |
| SSRF DNS-only | + internal service access + data returned | Medium |
| Host header injection | + password reset email uses injected host | High |
| Prompt injection | + reads other user's data (IDOR) | High |
| S3 bucket listing | + JS bundles contain API keys or OAuth secrets | Medium/High |
| Self-XSS | + CSRF to trigger it on victim without their knowledge | Medium |
| Subdomain takeover | + OAuth redirect_uri registered at that subdomain | Critical |
| GraphQL introspection | + auth bypass mutation or IDOR on node() | High |

## CVSS 3.1 QUICK REFERENCE

| Finding | Score | Severity | Vector |
|---|---|---|---|
| IDOR read PII, any user, auth required | 6.5 | Medium | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N |
| IDOR write/delete, any user | 7.5 | High | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Auth bypass → admin panel | 9.8 | Critical | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| Stored XSS → cookie theft, stored | 8.8 | High | AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N |
| SQLi → full DB dump | 8.6 | High | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N |
| SSRF → cloud metadata | 9.1 | Critical | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N |
| Race → double spend | 7.5 | High | AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N |
| GraphQL auth bypass | 8.7 | High | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| JWT none algorithm | 9.1 | Critical | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |

| What you have | Metric | Value |
|---|---|---|
| Exploitable over internet | AV | Network (N) |
| No special timing or race | AC | Low (L) |
| Free account needed | PR | Low (L) |
| No login needed | PR | None (N) |
| Admin needed | PR | High (H) |
| No victim action | UI | None (N) |
| Victim must click | UI | Required (R) |
| Reads all data | C | High (H) |
| Reads some data | C | Low (L) |
| Modifies all data | I | High (H) |
| Crashes service | A | High (H) |
| Affects only app | S | Unchanged (U) |
| Affects browser/OS/cloud | S | Changed (C) |

## KILL FAST RULES

1. **5-minute rule**: If you can't fill in Q1's template in 5 minutes → move on
2. **Precondition count**: More than 2 preconditions simultaneously required → kill it
3. **Impact test**: "What does attacker walk away with?" — if nothing tangible → kill it
4. **Admin bypass**: "Admin can do X" is NEVER a bug → kill it immediately
5. **Design doc test**: If it's documented behavior → kill it immediately
6. **Rabbit hole signal**: 30+ min on Q6 with no reproducible PoC → kill it

## ANTI-PATTERNS THAT LOSE MONEY

```
Writing a report before confirming the bug exists (most common)
Submitting theoretical impact without proof
"The API returns more fields than necessary" (sensitivity matters — is it actually sensitive?)
Chaining A+B into one report when they're separate bugs (two separate payouts)
Reporting B saying "similar to A in my other report" — fresh Gate 0 for every bug
Overclaiming severity — triagers trust you less next time
Under-describing impact — triager doesn't understand why it matters
```

---
> Attribution: sumber awarexone/Agentic-Bug-Hunter @ skills/triage-validation, lisensi MIT (authorized testing only).
