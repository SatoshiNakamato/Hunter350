---
name: web2-recon
description: Use when starting recon on any web target — full pipeline.
---

# WEB2 RECON PIPELINE
Full asset discovery from nothing to a prioritized URL list ready for hunting.

## SETUP (one-time)
```bash
export CHAOS_API_KEY="your-key-here"          # free key: chaos.projectdiscovery.io
echo 'export CHAOS_API_KEY="your-key-here"' >> ~/.zshrc
nuclei -update-templates                      # weekly
mkdir -p ~/.config/subfinder
cat > ~/.config/subfinder/config.yaml << 'EOF'   # free keys: virustotal, securitytrails, censys, shodan
virustotal: [YOUR_VT_KEY]
securitytrails: [YOUR_ST_KEY]
censys_apiid: YOUR_CENSYS_ID
censys_secret: YOUR_CENSYS_SECRET
shodan: [YOUR_SHODAN_KEY]
EOF
which subfinder httpx dnsx nuclei katana waybackurls gau dalfox ffuf anew gf interactsh-client
```

## THE 5-MINUTE RULE
If a target shows nothing interesting after 5 minutes of recon, move on. **Kill signals:** all subdomains 403/static marketing · no API endpoints in URLs · no JS bundles with interesting paths · nuclei 0 medium/high · no forms, no auth, no user data.

## STANDARD RECON PIPELINE
```bash
TARGET="target.com"
# 0: crt.sh (passive, no key)
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > /tmp/subs.txt
# 1: Chaos API
curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" -H "Authorization: ***" | jq -r '.[]' >> /tmp/subs.txt
# 2: subfinder + assetfinder
subfinder -d $TARGET -silent | anew /tmp/subs.txt
assetfinder --subs-only $TARGET | anew /tmp/subs.txt
# 3: DNS resolve + live hosts
cat /tmp/subs.txt | dnsx -silent | httpx -silent -status-code -title -tech-detect | tee /tmp/live.txt
# 4: URL crawl
cat /tmp/live.txt | awk '{print $1}' | katana -d 3 -jc -kf all -silent | anew /tmp/urls.txt
# 5: historical URLs
echo $TARGET | waybackurls | anew /tmp/urls.txt
gau $TARGET --subs | anew /tmp/urls.txt
# 6: nuclei
nuclei -l /tmp/live.txt -t ~/nuclei-templates/ -severity critical,high,medium -o /tmp/nuclei.txt
# Organize into recon/$TARGET/: subdomains.txt, live-hosts.txt, urls.txt, nuclei.txt
```

## ATTACK SURFACE TRIAGE
```bash
cat /tmp/urls.txt | grep -E "[?&](id|user|file|path|url|redirect|next|src|token|key|api_key)=" | tee /tmp/interesting-params.txt
cat /tmp/urls.txt | grep -E "/api/|/v1/|/v2/|/v3/|/graphql|/rest/|/gql" | tee /tmp/api-endpoints.txt
cat /tmp/urls.txt | grep -E "upload|file|attachment|document|image|avatar|photo|media" | tee /tmp/uploads.txt
cat /tmp/urls.txt | grep -E "/admin|/internal|/debug|/test|/staging|/dev|/management|/console" | tee /tmp/admin-paths.txt
cat /tmp/urls.txt | grep -E "/oauth|/login|/auth|/sso|/saml|/oidc|/callback|/token" | tee /tmp/auth-paths.txt
# gf patterns (tomnomnom/gf):
cat /tmp/urls.txt | gf xss | tee /tmp/xss-candidates.txt
cat /tmp/urls.txt | gf ssrf | tee /tmp/ssrf-candidates.txt
cat /tmp/urls.txt | gf idor | tee /tmp/idor-candidates.txt
cat /tmp/urls.txt | gf sqli | tee /tmp/sqli-candidates.txt
cat /tmp/urls.txt | gf redirect | tee /tmp/redirect-candidates.txt
cat /tmp/urls.txt | gf lfi  | tee /tmp/lfi-candidates.txt
cat /tmp/urls.txt | gf rce  | tee /tmp/rce-candidates.txt
# CSS-injection surface (no gf pattern): themes, profiles, HTML email renderers,
# rich-text editors, PDF generators → if any hit, run web2-vuln-classes "CSS Injection"
cat /tmp/urls.txt | grep -iE "theme|profile|signature|customize|email|invoice|pdf|render|markdown" | tee /tmp/css-injection-candidates.txt
```

## JS ANALYSIS
```bash
# SecretFinder (API keys, tokens in JS bundles)
source ~/tools/SecretFinder/.venv/bin/activate
python3 ~/tools/SecretFinder/SecretFinder.py -i "https://target.com/static/js/main.js" -o cli
cat /tmp/urls.txt | grep "\.js$" | head -50 | while read url; do
  echo "=== $url ==="; python3 ~/tools/SecretFinder/SecretFinder.py -i "$url" -o cli 2>/dev/null
done; deactivate
# LinkFinder (endpoints hidden in JS)
source ~/tools/LinkFinder/.venv/bin/activate
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com/app.js" -o cli
python3 ~/tools/LinkFinder/linkfinder.py -i "https://target.com" -d -o cli   # crawls JS from HTML
deactivate
```

## DIRECTORY FUZZING (ffuf)
```bash
ffuf -u "https://target.com/FUZZ" -w ~/wordlists/common.txt -mc 200,201,204,301,302,307,401,403 -ac -t 40 -o /tmp/ffuf-dirs.json
ffuf -u "https://target.com/api/FUZZ" -w ~/wordlists/api-endpoints.txt -mc 200,201,204,301,302 -ac -t 20
# IDOR fuzzing with authenticated request (req.txt with Authorization: Bearer ***
ffuf -request /tmp/req.txt -request-proto https -w <(seq 1 10000) -fc 404 -ac -t 10
```

## TARGET SCORING — GO / NO-GO (skip if score < 4)
Max bounty ≥ $5K +2 · large user base (>100K) or handles money +2 · program launched < 60 days +2 · complex features (API, OAuth, file upload, GraphQL) +1 · recent code/feature changes +1 · private program +1 · known tech stack +1 · source available +1 · prior disclosed reports to study +1.
**< 4:** skip · **4-5:** only if nothing better · **6-8:** good, 1-3 days · **≥ 9:** excellent, up to 1 week.

**Pre-dive hard kill signals:** max bounty < $500 **CHECK the severity→payout table before diving AND before submitting** — several programs pay NOTHING for Low (and some exclude whole classes like CSV injection/race conditions): a verified-but-Low finding there is worth zero, so the submit-vs-close decision is made on the payout table, not on finding quality; re-read the reject list per program since it differs even within one platform. · all recent reports N/A or duplicate (saturated) · scope is only a static marketing page · company < 5 employees with no revenue · your planned bug class explicitly excluded in rules. **Verify the program's basics from the platform page itself before dispatching hunt rounds** — scout briefs drift: a claimed report count of '~4' has been 250 on the live hacktivity page, and the product type can be wrong (a 'file-upload service' was actually a dropshipping storefront), which invalidates the planned vector list entirely; re-check scope/product/report-count in round 1, not in round 2. **Read the disallow list BEFORE selecting vectors, not after finding something** — programs that explicitly disallow IDOR/email-enum/host-header/CORS (common on mature community sites) leave only XSS/logic/config classes; pick vectors from the allowed set at dispatch time so a hunt round never spends requests on an unfundable class. When the policy page lists a payout history or the platform shows paid bounties to researchers in your region, treat that as a strong go-signal over raw band size.

## TECH STACK DETECTION (2 min)
```bash
curl -sI https://target.com | grep -iE "server|x-powered-by|x-aspnet|x-runtime|x-generator"
# nginx + PHP/7.4 → PHP · gunicorn/Express → Python/Node · ASP.NET → .NET · Tomcat → Java · X-Runtime: Ruby → Rails
# JS paths: /_next/static/ → Next.js · /static/js/main.chunk.js → CRA · /packs/ → Rails+Webpacker · /__nuxt/ → Nuxt
```
Stack → hunt-first map: Rails → mass assignment, then IDOR (`:id` routes) · Django → IDOR (ModelViewSet), then SSTI (mark_safe) · Flask → SSTI (render_template_string), then SSRF · Laravel → mass assignment ($fillable), then IDOR · Express → prototype pollution, then path traversal + debug surface (`/_debug`, `/__debug__` → web2-vuln-classes "Error Disclosure / Debug Endpoints") · Spring Boot → Actuator endpoints (→ same class), then SSTI (Thymeleaf) · ASP.NET → ViewState deserialization (if encrypted, also padding-oracle → web2-vuln-classes **Padding Oracle & Crypto Misuse**), then open redirect (ReturnUrl) · Next.js → SSRF via Server Actions + `/_next/data/` / `/_next/static/chunks/`, then open redirect via redirect() · GraphQL → introspection/auth bypass on mutations, then IDOR via node(id:) · WordPress → plugin SQLi, then REST API auth bypass · SPA (React/Vue/Svelte/Angular) → DOM XSS sinks via state/router (+ postMessage Testing entry points), then client-side route auth bypass (role check only in JS).

## CONTINUOUS MONITORING (once per target — alerts you before other hunters)
```bash
# New subdomain alerts — crontab: 0 8 * * * /bin/bash ~/monitors/subs-watch.sh
TARGET="target.com"; KNOWN="/tmp/$TARGET-subs-known.txt"
subfinder -d $TARGET -silent > /tmp/$TARGET-subs-fresh.txt
curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" -H "Authorization: ***" | jq -r '.[]' >> /tmp/$TARGET-subs-fresh.txt
NEW=$(comm -23 <(sort /tmp/$TARGET-subs-fresh.txt) <(sort $KNOWN 2>/dev/null))
[ -n "$NEW" ] && { echo "NEW SUBDOMAINS: $NEW"; echo "$NEW" >> $KNOWN; }

# GitHub commit watch — crontab: */30 * * * * /bin/bash ~/monitors/github-watch.sh
REPO="TargetOrg/target-app"; LAST_SHA="/tmp/$REPO-last-sha.txt"
CURRENT=$(curl -s "https://api.github.com/repos/$REPO/commits?per_page=1" | jq -r '.[0].sha')
[ "$CURRENT" != "$(cat $LAST_SHA 2>/dev/null)" ] && {
  echo "New commit on $REPO: $CURRENT"; echo $CURRENT > $LAST_SHA
  curl -s "https://api.github.com/repos/$REPO/commits/$CURRENT" | jq -r '.files[].filename' | grep -E "auth|middleware|route|permission|role|admin"
}
```

## PORT SCANNING (often skipped — don't skip; alt ports host admin panels, debug services, internal APIs — wins: :8080/actuator/env, :9200/_cat/indices, :6379)
```bash
cat /tmp/live.txt | awk '{print $1}' | naabu -port 80,443,8080,8443,3000,4000,5000,8000,8888,9000,9090,9200,6379 -silent | tee /tmp/open-ports.txt
```

## LOGIN SOFT-BLOCK DIAGNOSIS
Correct credentials failing with NO error message (no 'Incorrect password', no redirect) is a server-side throttle/lock, not a data problem — stop retrying immediately (retries extend the block), do not trigger repeated password resets (reset emails to throwaway domains are often suppressed too), and retest on a slow cron (hourly, capped) instead of interactively. Confirm with a control account: if a known-good login also fails silently, the block is per-IP, not per-account.

## SANDBOX / TEST-TIER SIGNUP (when program scope includes a sandbox)
Before automating any signup beyond the program's official researcher accounts, get explicit human sign-off. When approved: cap at 2 accounts, use agent-controlled mail.tm addresses, dummy data only, and STOP at any step demanding real KYC documents (ID/passport) — report the wall instead of working around it. Verifying email + creating one free object per account is enough for IDOR matrix testing.

## PROGRAM ONBOARDING (API quirks, Intigriti example)
- Program list: `GET https://api.intigriti.com/external/researcher/v1/programs?offset=0&limit=250` (Bearer PAT) returns `{maxCount, records}` — read `records`, not `content` (both keys exist; `content` is always empty on this endpoint).
- Take the program UUID VERBATIM from the list response — probing a half-remembered ID returns 403 and looks identical to the not-joined case, wasting a debug round.
- `GET /programs/{uuid}` returns 403 `FORBID001` until the researcher has joined/applied via the web dashboard; join/apply/follow endpoints via API are all 404 — joining is ALWAYS a user dashboard action, so surface it as a concrete 2-click instruction (program page → Apply; motivation field optional, a 1-line experience blurb passes). After the user joins, the same detail GET returns full scope + ROE verbatim.
- When the ROE contains mandatory request headers (e.g. `X-Bug-Bounty: <username>`, sha256 for non-alphanumeric usernames), automation bans, or alias-email account requirements — extract them to the coordination log BEFORE the first probe and apply to every subsequent request; a finding from non-compliant testing is unsupportable.

## API DOCS ON SCOPED SUBDOMAINS (probe before brute force)
Before fuzzing, probe `api.<target>/api/documentation`, `/api-docs.json`, `/docs/api-docs.json`, `/swagger.json`, `/openapi` on every in-scope API host — Laravel+Scalar/Swagger stacks frequently serve the FULL spec unauthenticated. A complete OpenAPI spec converts days of surface mapping into minutes: list every path with its `security` flag, and note the ID types — numeric path IDs (`{adId}`, `{campaignId}`, `{spotId}`) on a Bearer-JWT API pre-plan the exact IDOR suite (read + write + stats/revenue endpoints), so the only remaining blocker is one account, not discovery. Don't trust the docs page URL alone (`/api/documentation` served 200 while the guessed spec URL 404'd) — grep the docs HTML for the real spec path (e.g. `"/docs/api-docs.json"`). Spec in hand, still verify each claimed endpoint live once before planning attacks on it.

## IDOR PREREQUISITE CHECK (before investing in authz setup)
An IDOR suite is only executable if a valid FOREIGN object ID can be obtained ROE-compliantly: from a public page/bundle leak, a second own account (two-account diff), or creating one object on the own account and reading its ID format. Verify ONE of those three exists BEFORE registering/generating tokens — programs where object creation is KYC-gated (payment/ID verification wall) and IDs never leak publicly leave the IDOR track dead-on-arrival regardless of how clean the API spec looks. Error-shape probe first: hit the detail endpoint with a nonexistent ID — `200 {"message":"X NOT found"}` (instead of 401/403) means per-ID ownership checks with no existence leak either way; then a small paced probe (≤10, one ID space near the own account's ID) is legitimate testing, while blind enumeration to find the ID space violates every anti-automation ROE clause — if 10 probes miss, stop and close the track.

When a credential (API key/token) is pasted into chat, immediately write it to a chmod-600 env file instead of reusing the chat copy, never repeat the value in subsequent output, and remind the owner to regenerate it once the hunt on that target ends — chat transcripts are not a secrets store.

## ENV REACHABILITY KILL-SIGNAL (datacenter egress)
`curl` returning `HTTP 000 len 0` on the app/API subdomains (while the marketing `www.` host is 200) means the SaaS surface is DNS/edge-blocked from the environment — browser automation will not help (same DNS). Confirm once with a second subdomain, then close the track: only the marketing site was ever reachable, and its JS chunks are public CMS content with no hunt surface.

## H1 PROGRAMS & MANUAL-SIGNUP BLOCKERS
When a target program is on HackerOne and the researcher has an account: get an API token (identifier:token basic auth), pull `structured_scopes` + policy, and submit via API — full workflow and auth gotchas in references/hackerone-hacker-api.md. Signup forms behind Turnstile/reCAPTCHA and IP-blocked hosts never clear from datacenter egress — delegate the click-through to a human device with a controlled mail.tm email (created via API, inbox read by agent) instead of retrying; details in the same reference.

## EMAIL-OTP / STEP-UP GATES: PARENT READS THE INBOX (split-child pattern)
When a child agent blocks on an email-OTP (device verification, sensitive-change step-up), do NOT park the target: the parent can read the inbox live. Workflow: dispatch a child that ONLY triggers the OTP (reach the modal / click Resend), writes its state file, and EXITS immediately — then the parent fetches the code via the email API (query `from:<sender> is:inbox newer_than:15m`) and dispatches a new child with the code verbatim. Rules: codes are single-use and short-lived — have the second child fill and confirm within ~3 minutes; EVERY resend sends a new code and only the code with the NEWEST timestamp is valid (older ones fail with 'didn't work' even when typed correctly); the UI error 'We couldn't send the email. Try resending it.' can be FALSE — verify by actually fetching the inbox before believing a send failed (two Resend clicks = two fresh emails, despite both showing the error). One extra attempt per blocker max; if codes still fail after the newest-timestamp rule, the challenge is bound to a broken send and the gate is structural.

**Persistent browser profile = session persistence.** A Playwright `launch_persistent_context` user-data-dir keeps the logged-in session across runs — re-login (and its OTP) is often unnecessary; open the dashboard and check the URL before assuming an expired session. But: the dashboard stays interactive, so the helper script must NOT press Enter/click broadly after its task completes — a stray Enter on a dashboard can click an embedded third-party OAuth widget (Discord-class) and wander off-site. End scripts on a screenshot + context close, no extra keyboard input.

## AGGRESSIVE-WAF TARGETS (Akamai class) — automate the page, not the XHR
When an Akamai-fronted target 403s curl but loads fine in the harness browser, stop fighting from the terminal: recon by `fetch(url, {credentials:'include'})` from the page context (GETs pass Akamai once the page's sensor cookies exist; POSTs may still hard-403 'Access Denied' — that edge rule is server-side, accept and route around). Diagnosis ladder for a silent headless signup that never fires a network request: (1) `document.elementFromPoint(x,y)` at the button center — a cookie-consent overlay (OneTrust class) intercepts the click; dismiss it with a real mouse event first; (2) if the click is trusted and lands on the button but still no request, the SPA's state store ignored the synthetic input — native-setter + input events AND per-char CDP key events both fail on this framework class; do not keep escalating input fidelity, delegate the signup to a human device (prefer email+password signup targets over phone+OTP ones when picking between regional sites of the same retail group). Capture OTP/registration endpoints by patching fetch+XHR BEFORE interacting and logging request bodies — an empty-field submission still reveals the endpoint and payload schema for later authenticated testing.

Akamai sensor mechanics, proven in the harness: ~80 synthetic `Input.dispatchMouseEvent` mouseMoved events warmed the sensor enough that a previously hard-403 POST returned 202 — but a target whose sensor has already profiled the headless fingerprint stays 403 no matter how elaborate the warm-up (curves, wheel events, dwell). Warm up once and retry the POST once; if it still Access-Denies, stop burning time — the flag is on the environment, not the request.

Diagnosis tricks for silent headless forms: (a) SPA frameworks capture `window.fetch` at load, so YOUR fetch patch never sees the SPA's requests — read what actually happened from `performance.getEntriesByType('resource')` (each entry has `responseStatus`), don't trust the empty patch log as 'no request fired'; (b) before `Input.insertText` into a field, CLEAR it (`el.value=''; el.dispatchEvent(new Event('input',{bubbles:true}))`) — insertText appends to existing content, producing 'user@x.comuser@x.com' with `aria-invalid=true` and no visible submit error; (c) `elementFromPoint` returning null or the wrong element means the button is scrolled outside the viewport or an overlay covers it — `scrollIntoView({block:'center'})` then re-measure before every click, coordinates go stale after any scroll.

Before investing hours in one retail-group program, curl the sibling programs' signup pages and grep for `akamai|edgesuite` — sites under the same parent company share the same WAF edge, so if one is walled the whole cluster is (pick a different program instead).

When a signup must be delegated to a human device, pick the target by its AUTH TRANSPORT, not just bounty size: a target that issues a personal API token after signup (cloud consoles) lets the agent run the entire authenticated hunt via curl/REST with no WAF fight, while a cookie-session target makes the delegated signup useless — the human cannot export session cookies from their phone. Also rank signup method: email+password > phone+SMS-OTP (OTP needs a real number and one live SMS per test). Check both before committing hours: pull the program's ROE via API and verify the primary API host is documentable-REST (automation-friendly) rather than XHR-only behind bot protection. PerimeterX-class enforcement (an `*.<site>/v2/.../enforcement.html` iframe on the signup step) never clears headless even after an auto-pass looks pending — don't wait on it; delegate immediately. **Vercel Security Checkpoint ("Failed to verify your browser, Code 11", `x-vercel-mitigated: challenge` 429) is datacenter-egress-fatal at the edge**: both curl and the harness browser fail it with no solver path — don't spend a session on it; skip unless residential egress exists.

**Registration-denied is a policy block, not a WAF challenge.** Cloud providers (cloud consoles, IaaS) reject signups from datacenter IPs + temp-email domains with a hard 'Registration denied, contact support' — no amount of retrying or cookie consent clears it; skip the target instead of burning a support ticket.

**Cloudflare 'Just a moment' pacing.** ~20 rapid curl requests to one origin trip a challenge that also blocks the harness browser for the whole domain and does not auto-solve headless. Before it trips: cap sweeps at ~1 request per 10s and hard-cap the request count when handing work to a cron prompt. After it trips: wait minutes (not seconds), then one probe request; if still challenged, schedule a later run rather than hammering — the cooldown is origin-wide, shared between curl and browser sessions. When the wall is IP-reputation based (Turnstile 'Just a moment' on headed AND headless, signup 429 with a long window), don't keep interactive retrying within the session at all — create a cron job (e.g. 3 repeats, 4h apart) with a self-contained prompt that retries the login/signup once per run, reports success/failure to the chat, and stops after 2 attempts per run; reputation walls decay over hours, and the queued account work continues meanwhile on other targets.

## SPA BUNDLE → API REPLAY (hunt a SPA's backend from curl)
When a site's UI is automatable only through heavy SPA state, skip the UI: reverse the bundle, then replay the backend API directly with curl. Full recipe in references/spa-bundle-to-api-replay.md.
- Download the main bundle (`grep -o 'src="[^"]*main[^"]*\.js"'` on the page), then map the API surface: `grep -o 'httpClient\.\(get\|post\|put\)'` counts per method, and URL templates via patterns like `X+"/{id}/personal"` — this lists every real backend route the UI can touch, including ones the UI never offers you.
- Jackson (Java) rejects unknown JSON fields with the DTO class name in the error — send a deliberately wrong body once and the exception text hands you the exact DTO (`PersonalWithEmailRepeatRequestDTO`) and thus the expected body shape.
- Client-assembled security headers (`X-<Vendor>-SecurityData: none,...`) tell you what the server filter trusts from the client — probe whether a forged value changes the error class; a server-side secret per session still gating the flow means the design holds, not a bypass.
- Before hunting a captcha gate, find whether it is enforced: hit a gated endpoint directly with a valid session — an error about the NEXT step (policy, validation) instead of captcha means the gate is UI-only; an `assertNotARobot`-style exception means server-enforced. Client-side captcha key generation (`Math.random().toString(36)`) is a smell but only a finding if the server lets you set the expected answer or retry freely.
- Prefer program scope that lists `-accpt` / `-test` / `login-test` hosts as bounty tiers — acceptance environments are usually the softest config in the estate, and they are explicitly in scope.
- Captcha images fetched via API can be OCR'd with a vision tool (base64/JPEG body → save to disk → vision analyze) — but vision-readable captchas alone are usually judged 'by design'; the finding only exists when combined with a retry/answer-setting flaw. Before investing hours on a SaaS trial account for authz hunting, verify the FREE tier can actually mint the token types you need (Events integration tokens and service-account vault bindings are commonly gated to paid tiers) — a trial whose gated features are exactly your hunt surface is a dead track discovered only after signup.

## DESKTOP-CHROMIUM FALLBACK (when the headless browser harness dies)
When the browser harness fails with 'CDP response channel closed' even after an environment reset, drive a desktop Chromium instead of re-installing blind: launch it from the terminal with explicit DISPLAY/XAUTHORITY — discover the real display and Xauthority from the running Xvnc process (`tr '\0' '\n' < /proc/<xvnc-pid>/environ | grep -E '^DISPLAY|XAUTH'`), NOT from :0 (that fails with 'Missing X server'). Even better fallback: local `playwright` (pip) works headful on the desktop display from a plain terminal script — `python3` + `p.chromium.launch(headless=False, executable_path=..., args=['--no-sandbox'])` beats mouse-driving the desktop for form flows; write a persistent script that fills selectors and saves storage_state. Launch with `--no-sandbox --no-first-run --no-default-browser-check --user-data-dir=<fresh-dir>` and an explicit URL. Background-input clicks land unreliably on Chromium (effect 'unverifiable', screen unchanged) — use foreground delivery for clicks, and expect captcha/turnstile to LOOP forever in Chrome-for-Testing builds (fingerprint-flagged): hand the captcha+login step to a human device rather than retrying.

## POST-SIGNUP AUTH HAND-OFF (getting agent-executable access after a manual phone signup)
A manual phone signup is only useful if it yields credentials the AGENT can replay from the server. In order of preference, check for these BEFORE committing to a target whose signup must be delegated: (1) developer/API keys minted in the dashboard (pk_/sk_ pairs, personal access tokens) — the entire authed hunt then runs via curl; (2) an OAuth implicit-flow app the user can authorize on their phone (`response_type=token` — the access token arrives in the redirect URL fragment the user pastes back; make it revocable and revoke it when done); (3) the target's in-app docs playground / TryIt panel — it executes arbitrary paths with the user's live session from their browser, so the user pastes request paths and returns JSON, turning the panel into the R2 test vehicle when every other route is captcha-walled. (4) a password-reset link the user forwards as TEXT — the agent fetches it server-side (the token binds to the agent's own cookie jar, not the user's device), POSTs the new password with the page's csrf_token, and many apps auto-login on completion, yielding a full server-side session. Ask the user to copy the reset link WITHOUT clicking it. If none of the four exists, the signup is a dead hand-off. Reverse-engineering a documented HMAC request-signing scheme out of the docs JS bundle (grep for `x-signature`, `string to sign`, `HMAC-SHA256`) is usually fast and worth it — but verify the scheme LIVE on one control request before building a suite: documented auth may not be deployed on the app host, and the documented API base URL may not even resolve (a NXDOMAIN api.<target> found via DoH, not just local resolver, is an availability/config gap worth noting — but it is not a paid finding on its own). Cap the auth-matrix guessing at ~10 requests; past that, the wall is structural and the answer is one of the four hand-off routes above, not more signature variants. When checking whether an endpoint enforced auth, compare SIGNED vs UNSIGNED on the same path: a `404 Not found` can fire BEFORE the auth middleware (nonexistent route), so '404 means signature accepted' is a false positive — only a signed request returning 200-with-data (or a distinctly different error class than the unsigned one) proves the scheme works.

**Cleanup discipline after an authed hunt:** before closing the round, revoke every credential minted for it (DELETE the OAuth token endpoint, regenerate/remove API keys, delete test objects like audit shows/sites), delete token/key files from the workspace, and record the revocations in the fact-sheet — leftover live tokens in `.private/` files are a standing liability and a bad look in any future disclosure. Prefer revocable credential types (implicit-flow tokens, dashboard-minted API keys) over passwords when choosing the hand-off route precisely because cleanup is then one request.

**Plus-alias email gotcha:** many forms reject `user+tag@gmail.com` outright ('email format invalid'), and a mistyped address with appended letters (`usersitetag@`) is a DIFFERENT address nobody owns — verification/reset emails vanish silently and email-dependent flows look broken when they are just misaddressed. Have the account owner read back the exact email shown in the account settings before debugging any missing-email flow, and default to the plain main address when a program rejects plus-aliasing.

## NO-MUTATION WRITE-AUTHZ TEST (prove IDOR-write without touching others' data)
To test write authorization on another user's object without actually mutating it, send the update with the object's CURRENT values verbatim (read them first from the public/own-account view): a 200 response proves the authz bypass while the data is byte-identical afterwards. Reserve direct probes of destructive endpoints (DELETE, key/secret rotate) for own-account positive controls only — a cross-user rotate that succeeds IS the mutation, so the 200-on-identical-update route (plus a 403 on the destructive endpoint's cross-user attempt, accepted as evidence without needing it to succeed) is the ROE-safe proof pattern.

## USER-AS-HANDS PAYLOAD EXECUTION (when egress is fully walled)
When the target edge (Cloudflare/Bot-Management) blocks every request from the environment AND the harness browser is flagged, content-injection tests can still run BY delegation: the payload class matters — stored-XSS/markup-injection testing only needs a HUMAN to paste payloads into their own account from their phone and screenshot the rendering (own-content posting is ROE-legal and the result is verifiable from a screenshot), while session-token flows are NOT delegatable (the human cannot export cookies). Pick targets accordingly: prefer API-token-issuing or anon-surface targets when the egress is walled; check the POLICY for explicit allowance of pre-labeled researcher trial accounts ('up to 2 accounts marked securityresearch') before declaring an account blocker — some self-hosted programs sanction exactly the accounts you need, making a trial-signup r2 fully agent-executable.

## AUTONOMOUS AI PENTEST CLIS (e.g. Strix) — authorized targets only
Use as the recon-first 'learn the app' accelerator the methodology requires, never as a point-and-shoot at arbitrary targets: only in-scope program assets, locally cloned repos, or own dummy apps.
- Install into a project venv (not system pip): `source <venv>/bin/activate && pip install strix-agent`; needs Docker running.
- Headless run: `STRIX_LLM="openai/<vendor>/<model-path>" LLM_API_KEY=<key> OPENAI_API_BASE="<base>" strix -n -t <target> -m quick --max-budget 0.5` — the LiteLLM id must include the full vendor/model path after `openai/` or the API 404s. Exit 0 = ran; check `strix_runs/<run>/run.json` (llm_usage vs budget) and `vulnerabilities.json` for findings.
- Findings are CANDIDATES, not reports: each one still needs a live raw request+response proof (FAKTA check) before it can go anywhere — Strix output feeds the candidate queue, it does not replace validation.

## OUTPUT-FILTER BYPASS VIA PARAM-NAME ENCODING + CHAIN CHECKLIST (raising a Low)
- Output/redaction filters that match the RAW query string while the framework decodes parameters later are bypassed by percent-encoding the PARAM NAME (`?pass%77ord=x`, `?%6Fverride=x`) — the filter misses the encoded name, the decoded name reaches the handler, and the value appears unredacted in error responses and access logs. Verify live with 2 read-only requests: bare param → redacted; encoded param → unredacted. Before writing any report, read the auth validator in the recovered source to fix the severity ceiling: if the filter is used ONLY in output/logging and never in authorization, the finding is Low no matter how the leak looks.
- Chain checklist to raise a credential-redaction Low (each hypothesis must end as PROVEN / KILLED / UNCONFIRMABLE): (1) log-read exposure — log-viewer endpoint, path traversal to log files (405/400 on guesses = dead); (2) victim-controlled credential transmission — GET forms carrying password fields (hostable on an attacker page), redirects that preserve query strings (check the live Location header — dropping the query kills this), fetch-URL-from-query endpoints; (3) log shipping to third-party SaaS (grep logback/log4j/Sentry config in the repo) — static indicators without live proof do not support a report. All three dead → close the track, keep the fact-sheet as methodology record.

## APK STATIC RECON (mobile-first bounty targets)
- Programs scoped to 'app + backend API' with the web portal excluded: pull the Android APK from a mirror, decompile with jadx (`jadx --no-res -d jadx_out tc.apk`), then extract: API hosts (config/URL-producer classes reveal base host + per-service subdomains), endpoint paths (`api/v1/...` string literals across feature repos), and hard-coded secrets (`secret|token|apiKey` greps in repository implementations). One ~100MB APK yields the entire backend surface without any account — map everything before touching the network.
- Verify a hard-coded secret LIVE with 2 read-only requests: without the header → gate error ('Required request header X not present') proves the gate exists; with the header → any structured response proves the secret is accepted at service level. Frame the claim precisely: `HTTP 200` whose body says `responseStatus:500 / 'no valid session'` means 'passed service auth, stopped at the next layer' — never 'fully authenticated'; overclaiming invites the Not-Applicable stamp. The accepted-secret-but-needs-session body pattern is the standard shape for a Medium, with High reserved for a proven cross-user/cross-session escalation.
- Real-money exchange ROE: parameter tampering only on the own account, amount 0/1, and if a tampered response indicates success — STOP, document, never cash out or repeat; the fact-sheet ships without the exploit executed.
- Expected blockers: datacenter-IP 403 at the app's API edge, phone verification for signup, no emulator in the environment — report them as blockers rather than burning hours; only a human can clear signup walls.

## SECRET SCANNING IN JS BUNDLES
```bash
trufflehog filesystem --only-verified recon/$TARGET/ 2>/dev/null
source ~/tools/SecretFinder/.venv/bin/activate
cat /tmp/urls.txt | grep "\.js$" | head -100 | while read url; do
  python3 ~/tools/SecretFinder/SecretFinder.py -i "$url" -o cli 2>/dev/null
done; deactivate
wget -q -r -l 1 -A "*.js" -P /tmp/js-files/ "https://$TARGET" 2>/dev/null
grep -rn "api_key\|apiKey\|client_secret\|access_token\|private_key\|AWS_SECRET\|AKIA" /tmp/js-files/ 2>/dev/null
```

## GITHUB DORKING FOR TARGET
Dorks: `org:TARGET_ORG password|api_key|"Authorization: Bearer ***"|.env|"BEGIN RSA PRIVATE KEY"`.
```bash
gh search code "api_key" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | jq '.'
gh search code "password" --owner "$TARGET_ORG" --json path,repository 2>/dev/null | head -20
python3 ~/tools/GitDorker/GitDorker.py -t GITHUB_TOKEN -d ~/tools/GitDorker/Dorks/alldorksv3 -q "$TARGET" -org
```

## SOURCE DISCLOSURE & EXTRACTION
Recovering source converts black-box into white-box hunting. A bare listing is Low/Info alone; it becomes Medium/High/Critical when the source yields hardcoded secrets, a confirmed injectable sink, or bypassable auth logic. **Disclosure is not the bug — the bug is what it enables.** Ask: "With this source in hand, can I prove a concrete attack RIGHT NOW?" Empty dump / public framework code → N/A, kill it.

### Triage scan — every live host first
```bash
for host in $(awk '{print $1}' /tmp/live.txt); do
  for p in /.git/HEAD /.git/config /.svn/wc.db /.svn/entries /.hg/requires /.bzr/branch-format \
           /.DS_Store /.env /web.config /WEB-INF/web.xml /application.properties /config.php.bak /backup.zip /.git/logs/HEAD; do
    code=$(curl -s -o /dev/null -w "%{http_code}" "$host$p")
    [ "$code" = "200" ] && echo "[HIT] $code  $host$p"
  done
done | tee /tmp/disclosure-hits.txt
nuclei -l /tmp/live.txt -tags exposure,config,git,backup -severity info,low,medium,high -o /tmp/exposure.txt
```

### Exposed VCS — dump it, don't just report the 200 (history holds deleted secrets)
```bash
# Git: git-dumper reconstructs the tree even with listing OFF
pipx install git-dumper
git-dumper "https://target.com/.git/" /tmp/dump-target
git -C /tmp/dump-target log --all --oneline
git -C /tmp/dump-target log -p --all | grep -iE "password|secret|api[_-]?key|token|BEGIN .*PRIVATE KEY"
git -C /tmp/dump-target show $(git -C /tmp/dump-target rev-list --all)   # walk objects if checkout is partial
# Alt: GitTools gitdumper.sh + extractor.sh (broken index)
~/tools/GitTools/Dumper/gitdumper.sh "https://target.com/.git/" /tmp/dump-gt
~/tools/GitTools/Extractor/extractor.sh /tmp/dump-gt /tmp/dump-gt-src
# Sanity: .git/config (remote URL), .git/logs/HEAD (ref log → SHAs)
# SVN 1.7+: one SQLite DB → file list + blob hashes; pristine at /.svn/pristine/<2-char>/<sha1>.svn-base
curl -s "https://target.com/.svn/wc.db" -o /tmp/wc.db
sqlite3 /tmp/wc.db "SELECT local_relpath, checksum FROM NODES;"
# SVN ≤1.6: /.svn/entries + /.svn/text-base/*.svn-base. Tools: svn-extractor / dvcs-ripper rip-svn
# Mercurial/Bazaar: .hg/requires / .bzr/branch-format, then dvcs-ripper rip-hg.pl / rip-bzr.pl -v -u https://target.com/.hg/
```

### `.DS_Store` — recursive directory map without brute force
```bash
pip install ds-store
python3 ~/tools/ds_store_exp/ds_store_exp.py "https://target.com/.DS_Store"   # recurses, writes ./<target>/
grep -rilE "backup|admin|config|\.sql|\.zip|\.bak|internal|test" ./target.com/
# Manual single file: curl -s ".../.DS_Store" -o /tmp/dsstore && strings /tmp/dsstore | sort -u
```

### Backup / temp / swap file fuzzing (shadow copies serve raw source)
```bash
cat /tmp/urls.txt | unfurl paths | sort -u > /tmp/known-paths.txt
# Fuzz the EXTENSION on a known basename
ffuf -u "https://target.com/configFUZZ" \
     -w <(printf '%s\n' .bak .old .orig .save .swp .swo .tmp .txt '~' .1 .copy .inc .dist .sample) -mc 200 -ac -t 20
# Archive extensions on bare hostname + common roots (full-site dumps)
ffuf -u "https://target.com/FUZZ" \
     -w <(for n in backup bkp www web site app source release dist html public_html "$(echo target)"; do
            for e in .zip .tar.gz .tar .rar .7z .tgz .sql .sql.gz; do echo "$n$e"; done; done) -mc 200 -ac -fs 0 -t 20
# Vim swap recovery: .<name>.swp → vim -r
curl -s "https://target.com/.index.php.swp" -o /tmp/index.php.swp && vim -r /tmp/index.php.swp
# SecLists: Discovery/Web-Content/BackupFiles.fuzz.txt, raft-large-files.txt
ffuf -u "https://target.com/FUZZ" -w ~/wordlists/SecLists/Discovery/Web-Content/BackupFiles.fuzz.txt -mc 200 -ac -fs 0 -t 30
```

### PHP source read — `php://filter` and `.phps` (needs an LFI/include sink: ?page=, ?file=, ?template=)
```bash
curl -s "https://target.com/?page=php://filter/convert.base64-encode/resource=index.php" | grep -oE '[A-Za-z0-9+/=]{40,}' | base64 -d
curl -s "https://target.com/?page=php://filter/convert.base64-encode/resource=config.php" | grep -oE '[A-Za-z0-9+/=]{40,}' | base64 -d
# allow_url_include on → php://filter can chain to RCE (test under program rules)
# .phps — highlighted source view, no LFI needed; try on every named script
for f in index config admin login db; do curl -s -o /dev/null -w "%{http_code} $f.phps\n" "https://target.com/$f.phps"; done
```

### Env / config leaks — credentials in the open
| File | Stack | Inside (escalation) |
|---|---|---|
| `/.env` `/.env.local` `/.env.production` | Laravel / Node / Rails | `DB_PASSWORD`, `APP_KEY`, `AWS_*`, `STRIPE_*`, mail creds |
| `/web.config` `/connectionStrings.config` | ASP.NET / IIS | DB connection strings, machineKey (→ ViewState RCE) |
| `/WEB-INF/web.xml` `/WEB-INF/classes/*.properties` | Java / Spring | `jdbc.properties`, datasource creds, servlet mappings |
| `/application.properties` `/application.yml` | Spring Boot | DB creds, `management.endpoints` exposure (→ Actuator) |
| `/config.php` `/wp-config.php` `/configuration.php` | PHP / WP / Joomla | DB creds, auth salts, secret keys |
| `/appsettings.json` `/secrets.json` | .NET Core | connection strings, JWT signing keys, client secrets |
| `/.aws/credentials` `/.npmrc` `/.dockercfg` | misc | cloud / registry tokens |

```bash
for p in /.env /web.config /WEB-INF/web.xml /application.properties /appsettings.json /config.php /wp-config.php /configuration.php /.git/config; do
  body=$(curl -s "https://target.com$p")
  echo "$body" | grep -iqE "password|secret|api[_-]?key|aws|jdbc|connectionstring|begin .*private key" && echo "[SECRET?] https://target.com$p"
done
# WEB-INF/web.xml is shielded by the servlet container — reachable only via path-traversal/LFI.
# If you can read it, you almost certainly have a traversal bug worth far more than the disclosure.
```

### Turn the recovered source into the bug
```bash
SRC=/tmp/dump-target
# 1) Secrets in tracked files AND git history (deleted ≠ gone)
trufflehog filesystem --only-verified "$SRC"
git -C "$SRC" log -p --all 2>/dev/null | grep -iE "password|secret|api[_-]?key|token|AKIA|-----BEGIN"
# 2) Dangerous sinks → confirm an injectable path, then test live
grep -rnE "eval\(|assert\(|system\(|exec\(|popen\(|unserialize\(|pickle\.loads|yaml\.load|Runtime\.exec" "$SRC"
grep -rnE "(SELECT|INSERT|UPDATE).+\\\$_(GET|POST|REQUEST)|\.format\(.*request|f\"SELECT" "$SRC"   # SQLi
grep -rnE "include|require|render_template_string|fopen\(.*\\\$_" "$SRC"                            # LFI / SSTI
# 3) Auth logic bypassable with certainty (hardcoded checks, weak JWT secret, debug flags,
#    default admin creds, IP allowlists, signature-verification gaps)
grep -rniE "debug *= *true|is_admin|jwt.*secret|verify=False|disable.*auth|backdoor|TODO|FIXME" "$SRC"
# 4) Internal hostnames/endpoints not in URL list → new attack surface (+ SSRF targets)
grep -rohE "https?://[a-zA-Z0-9.-]+(:[0-9]+)?(/[^\\"' ]*)?" "$SRC" | sort -u
```
Severity ladder: `path returns 200` = Info → `recovered full source` = Low → `+ verified secret OR confirmed exploitable sink` = High/Critical. Submit at the top of the ladder you can *prove*. Known pattern: exposed `.git` dumped, credentials mined from commit history → ATO/admin access (e.g. U.S. DoD `.git` exposure, hackerone.com/reports/1624157); `.DS_Store` recursion has revealed backup archives and debug-mode internal panels fuzzing missed. Don't invent dollar figures — prove the chain.

## 30-MINUTE RECON PROTOCOL
- **0-5 program page:** ALL in-scope assets · out-of-scope list (common trap) · safe harbor · accepted impact types · average bounty (generosity signal). For informal programs announced only on social media (email-based reports, no scope page): verify legitimacy FIRST — cross-check the announcement on the project's official X/site, scan the domain on public crypto-scam blocklists, and read third-party reviews. Tell the report owner upfront that email-based rewards are discretionary and payment is not guaranteed; spend time accordingly.
- **Grep the PAGE HTML, not only the downloaded chunks.** Next.js RSC pages embed the interesting strings (endpoint paths, API hosts, component code, embedded third-party payloads) in inline `<script>self.__next_f.push(...)</script>` blobs; chunk files alone are often generic wrappers with zero juice.
- **Grep the main JS bundle for `"/(api|v1|admin|auth|user|order|wallet)/..."` string literals** — it lists the real backend route names plus client-side admin route trees (`/admin/manual-payments`, `/admin/pay-all`, ...) even when the admin panel is a separate host, and `https?://` literals expose third-party integrations and hardcoded RPC/API keys. When an admin panel serves the SAME bundle as the main app, the whole admin route tree is readable without any access.
- **Enumerate API routes with a small Python urllib loop** (write a probe script, timeout 6s per request, skip HTTP 404, print status+body head). Sudden waves of 502 from the origin mean the backend rate limiter engaged — stop the sweep, wait, resume slower rather than pushing through.
- **Unauthenticated-but-200 endpoints that echo per-user state** (`{"application": null}` style) are a Weak-Auth/Info finding class: compare against the same route WITH a token and check whether the response changes.
- **Payload CMS hosts: probe its REST API directly before anything else.** A Payload CMS instance (admin panel on `admin.<host>`, recognizable by its bundle/CMS markers) exposes every collection at `GET /api/<collection>` — when access control is left at defaults, that returns 200 with full pagination (`totalDocs`, `totalPages`) and per-user data (names, emails, message bodies) to anonymous callers, and `PATCH /api/<collection>/:id` may also be open. Test WRITE only on a canary you created yourself (POST a record anonymously, then PATCH it and show the field changed) — cross-id inference comes from the open LIST, never from mutating someone else's record; DELETE is often properly gated while PATCH is not, note both. This class reads as Critical when the collection is support chats/PII.
- **5-15 asset discovery:** standard pipeline; focus on live.txt.
- **15-25 surface map:** gf patterns + interesting-params grep.
- **25-30 manual exploration:** Burp proxy on; register account; perform main user actions (create/read/update/delete); note all API calls in history; look for endpoints not in your URL list.
- **Auth token storage: check sessionStorage FIRST** — modern SPAs keep the backend session token in sessionStorage (e.g. `api_token`), not localStorage; localStorage only holds the identity-provider tokens. Probe both, plus cookies, before concluding no token exists.
- **Reading long JWTs through browser automation: read in 100-char chunks** — helper `js()` results redact/truncate token-like strings, so `sessionStorage.getItem('api_token')` returns `***`; sliced chunks below the redaction threshold return intact, rejoin them in Python.
- **Browser harness and SSH terminal are separate filesystems** — a file written by the browser-exec workspace is not visible to terminal `cp`/`cat` (and vice versa); pass data through chat, or re-fetch it in the context that needs it.
- **js() promises must resolve in under 5s** (CDP evaluate response timeout) — for anything slower (network probes, WS handshakes), store results in a `window.__var` from one js() call, `time.sleep()` in the Python layer, then read the variable back with a second js() call. Top-level `await` is a SyntaxError in browser_exec code; use the helper functions synchronously.
- **WebSocket endpoints of CDN-fronted targets close instantly (1005/1006) from datacenter egress — even from a real page context on the target's own origin.** Probe once from the page (frame protocol learned from the bundle), and if the upgrade is dropped before any frame, park the candidate as 'needs account + residential/target-jurisdiction egress' instead of retrying from the cloud environment — the block is infra-level (Cloudflare/edge), not a code detail you can work around.
- **SPA WebSocket clients are usually auth-after-connect**: the bundle's WS class sends one `authenticate {token}` frame on open and then receives server-push events with no per-channel subscribe. Extract the frame format by grepping the bundle for `type:"authenticate"` / `new WebSocket(` before probing.
- **System Python is externally-managed (PEP 668)** — `pip install` fails; for a missing probe package create a project venv (`python3 -m venv .venv && .venv/bin/pip install websockets`) instead of fighting the system interpreter.
- **Privy email-OTP login is automatable; raw Privy API tokens are not.** Auth via `auth.privy.io/api/v1/passwordless/init|authenticate` returns a token, but backends reject it ("Invalid Privy session") because the SDK session context is missing — run the UI flow instead (works reliably): open modal → fill email with native value setter + `input` event → click Continue → Submit → 6 OTP boxes → fetch OTP from mail.tm API (message created after flow start; init 200 always sends a new one) → fill boxes digit-by-digit with native setter. On a returning account the modal shows the email as a "Recent" row that JS selectors miss — click it by viewport coordinates from a screenshot. Wait for the literal text "Success!" in the dialog, then reload; the SPA mints the backend session itself. See references/privy-email-otp-login.md.
- **IDOR automation: foreign-key pluralization.** Collect every `*_id` (user_id, account_id, org_id, order_id) from API responses, then try the plural endpoint for each (`/users/<id>`, `/orders/<id>`) cross-account; also test whether an ID scoped to a restricted context (workspace/private) resolves through the public/unauthenticated variant of the same endpoint. Dismiss UUIDv4-keyed resources as non-enumerable — only pursue if IDs are sequential or short.
- **Secrets-in-URL leakage to third parties.** When a page URL carries a token (reset token, email confirmation, API key, OAuth state), pull the page's full outbound request list from the browser and grep destinations other than the target's own domain for the same token in URL/query/body — tokens routinely leak to analytics/CDN/error-tracker endpoints. In a browser harness: intercept via CDP Network events or read `performance.getEntries()` after the page loads.
- **Prioritize:** 1) API endpoints with ID parameters → IDOR · 2) file upload → XSS/RCE · 3) OAuth/SSO flows → auth bypass · 4) search/filter with user input → SQLi/SSRF/SSTI · 5) admin/debug endpoints → auth bypass.

---
> Attribution: sumber awarexone/Agentic-Bug-Hunter @ skills/web2-recon, lisensi MIT (authorized testing only).
