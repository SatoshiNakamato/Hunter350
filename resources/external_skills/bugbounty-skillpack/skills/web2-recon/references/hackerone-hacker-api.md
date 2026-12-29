# HackerOne Hacker API — program access & report submission via user token

## Auth
- HTTP Basic auth: `identifier : token` (the identifier entered when the token was created, NOT the username/email). Store both in a 0600 file; never print the token back.
- Quick validity probe: `GET /v1/hackers/me/reports` (needs auth; `"data":[]` = valid). Note `/v1/me` is a CUSTOMER endpoint — a valid hacker token on it returns 401 with detail 'These credentials are not a Customer API token', which still confirms the pair was recognized. A plain 401 with no detail = wrong identifier or wrong token.
- User-side token is full-account access: tell the owner to revoke it when done.

## Program recon (all under /v1/hackers/)
- `GET /v1/hackers/programs/<handle>` → attributes.submission_state ('open' = can submit), policy (write it out and read the WHOLE policy — test-account naming rules, header identification requirements, tier tables live here).
- `GET /v1/hackers/programs/<handle>/structured_scopes?page[size]=100&page[number]=N` → paginated; total assets and the eligible_for_bounty flag per asset. Drive the hunt brief off this list verbatim (per-file scope rule).
- Program responses may be flat (attributes at top level, no 'data' wrapper) — parse defensively.
- Read endpoints: ~600 req/min; write (report creation): 25 req/20s.
- Report creation is `POST /v1/hackers/reports` with program handle, severity_rating (now required by most programs), and markdown vulnerability_information.

## When the researcher already has an H1 account
Prefer the existing account over creating a new one: older accounts are trusted more by triagers. Two modes: (1) researcher sends an API token → agent does recon + submits via API; (2) researcher joins the program in their browser, agent hunts and drafts the report, researcher submits. Payout lands on the researcher's H1 account payout settings.

## Signup automation blockers (datacenter egress)
- HackerOne signup, and many target signup forms (Cloudflare Turnstile, reCAPTCHA v2), never pass from a datacenter IP — image challenges can be answered 'correctly' repeatedly without the token ever being minted. Some target hosts are hard IP-blocked (403 at the edge on every path, even from a page context on that origin).
- Do not burn an hour on retries: as soon as a challenge fails twice, hand the signup to a human device with instructions, and keep everything else server-side.
- Give the human a CONTROLLED email (mail.tm) whose inbox the agent reads via API — verification/reset links are then handled server-side:
  - new address: `POST https://api.mail.tm/accounts {address, password}` then `POST /token` → store {email, password, token} in a 0600 file.
  - inbox: `GET /messages` with Bearer token (list), `GET /messages/<id>` for links.
- The SAME mail.tm account holds only ONE address — a second controlled email means creating a second mail.tm account via the API above.
- If the researcher registers with the controlled email and later login fails server-side while the inbox is empty: suspect the password differs (a trailing symbol counts), and test the exact string before theorizing about verification state.
- Test accounts follow the program policy exactly (naming format so triagers recognize the researcher, max count — commonly 3); keep one account per purpose (A creates objects, B probes them) for the IDOR matrix.
- Byte-level soft-block diagnostic: POST the correct and an intentionally wrong password and compare the response bodies — byte-identical 200 responses mean the WAF is not evaluating credentials at all (IP soft-block), so no password variant can work. One-shot cronjob retry after hours, or hand the session to a human device; never escalate attempt frequency.
- Read the login result precisely before theorizing: an explicit 'Incorrect username and password' = wrong credential; silence (no error, no redirect) after submit = likely temporary lockout from repeated failed attempts. When MULTIPLE accounts (including one that logged in successfully earlier in the same session) fail identically and silently, it is a site-level/IP throttle, not a credential problem — control-test one known-good account first, and never trigger password resets while throttled (the reset email joins the same throttle queue). After 2-3 failed logins STOP and wait 30-60 min (a one-shot retry cronjob beats in-conversation retries) instead of cycling variants — more attempts extend the lock and pollute the evidence log.
- The parent agent verifies each credential once and passes the EXACT working string (trailing symbols included) into every subagent brief. A subagent guessing password variants burns a whole hunt leg on a typo — credentials are not a discovery exercise.
- Password-reset-as-recovery only works if the controlled inbox demonstrably receives mail from that program; some programs' SMTP silently drops disposable domains. Trigger reset once, poll the inbox a few minutes, and if nothing arrives switch to a human device for the reset step instead of re-triggering.
