# Cross-tenant authz testing via vendor sandbox tenants

Playbook for API-first fintech bounties: the sandbox is explicitly in scope, lets you mint two isolated tenants with real API keys, and turns authz/IDOR testing from guesswork into a controlled experiment. ROE: sandbox hosts are the friendliest surface; keep request rate low (<5/s), no fake webhooks to customer infrastructure.

## 1. Bootstrap test accounts
- Email: create throwaway inboxes programmatically (mail.tm API: `GET /domains`, `POST /accounts`, `POST /token` for a bearer to read `/messages`). Save {address, password, mail-token} to a chmod-600 file; verification mails are read via API, links extracted by regex.
- Signup gates (Cloudflare Turnstile, reCAPTCHA Enterprise) fail in headless browsers SILENTLY: the widget iframe never renders, the submit POST returns 200 with the same page, no email arrives, no error is shown. Detect it by patching fetch/XHR to log requests+response bodies (`window.fetch=async(...)=>{const r=await of(...); if(url includes graphql){push(await r.clone().text())}}`) — a `BotBehaviourException`-style error confirms the gate. Do NOT loop retries; hand the pre-filled credentials to a human and have them complete signup on their phone, then continue programmatically.
- Verification codes in sandboxes are usually fixed (docs say so) or arrive via the mail.tm inbox.
- 2FA: pick Authenticator app — the setup page shows the base32 secret as a manual code; screenshot/manual code = you can generate TOTP codes yourself (`hmac-sha1(key, floor(unix/30))` hotp-style). Offer SMS as the privacy-preserving alternative for dummy accounts.
- Login for automation: if password login is captcha-gated, skip browser login entirely — the vendor dashboard can mint an API token (Basic auth `client_id:client_secret`, or Bearer). Tokens authenticate REST/GraphQL directly and are what you actually test.

## 2. The cross-tenant experiment
- Tenant isolation bugs need TWO SEPARATE applications/accounts (one API key each) — two users under one key are the same tenant and cross-access is expected behavior, not a bug. Portals often do NOT expose 'create application' in the UI (app is created at signup) — register a second account instead.
- Build a full tenant on each key: create user → verify email/mobile → complete KYC (sandboxes expose simulate endpoints like `PATCH /simulate/user/kyc` to approve without documents) → create wallet → note all object IDs.
- Then replay, from key B, every object of tenant A: GET reads (user, wallet, account, transactions), and state-changing actions (verify, KYC start, resend, enrich, withdraw). Baseline each same-tenant call first (expect 200) so a 401 means authz, not a broken signature. Object IDs: sequential/enumerable IDs make misses more damning; UUIDs still testable.
- All-blocked = isolation solid (document and move on — it closes a scenario cleanly); any 200 or 403-vs-404 differential on a cross-tenant object = solid lead, re-verify repeatedly before drafting.

## 3. Auth-scheme notes
- Probe error-shape diffs (401 vs 404) to map live routes before having credentials; error messages that distinguish header order/missing headers leak the auth model.
- Docs' code snippets are the ground truth for signatures; SDKs on GitHub confirm. Server-side body re-serialization (compact JSON) is the #1 silent mismatch — see SKILL.md #12 pitfall.
- Vendor dashboards may support only one application per company account; plan the second account from the start (many programs/TOC allow a small number of test accounts — check ROE).
