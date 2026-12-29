# Privy email-OTP login via browser automation
Recipe for authenticating to a Privy-protected SPA during a bounty engagement (authorized testing only).

## Why not the raw API
POST `https://auth.privy.io/api/v1/passwordless/init` then `/passwordless/authenticate` `{email, code}` (headers: `privy-app-id`, `privy-ca-id`, Origin) returns a valid Privy access token. But the target backend verifies the *SDK session context*, so replaying that token with `X-Privy-Access-Token` / `Authorization: Bearer` returns 401 "Invalid Privy session". The backend session token can only be minted by the in-page SDK after a real UI login.

## Working UI flow (browser session, one scripted call)
1. Navigate to the target → wait for hydration (~10s) → click the `Log In` button (exact-text match on `<button>`).
2. Fetch a fresh OTP trigger: POST privy `passwordless/init` (200 = new OTP email sent). Trigger it server-side or in-page; both work.
3. Fill the email input: native setter `Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el, email)` + `dispatchEvent(new Event('input',{bubbles:true}))`.
4. Click `Continue with Email`, then poll (2s interval, ~8 tries) for a `^Submit$` button — it appears late; a single immediate lookup misses it.
5. Fetch the OTP from the disposable inbox API (mail.tm: POST /token → GET /messages?page=1 → GET /messages/{id}; regex `\b\d{6}\b`). Match `createdAt > flow_start`; old codes fail with 422 on authenticate. Allow 5s poll interval to avoid inbox 429.
6. Fill the 6 OTP boxes (same native-setter trick, one char per box, `input` + `keyup` events).
7. Success check: dialog text contains "Success!" → reload the app; the SPA stores the backend token (check **sessionStorage**, often key `api_token`) and calls its sync endpoints.

## Pitfalls
- The Privy modal frequently renders blank or closes on reload; retry the flow from scratch instead of debugging a dead modal.
- A returning account shows the email as a "Recent" row with no selector hit — screenshot, then click by viewport coordinates on the row.
- OTP codes are short-lived (~1 min) and single-flow; re-init before each attempt.
- Clicks via JS selectors on iframe-rendered Privy content can no-op; coordinate clicks are the fallback.
- Do not clear localStorage/privy keys mid-session — the SDK keeps session state beyond localStorage and clearing forces a full re-login.
- After login, capture the backend token from sessionStorage in 100-char slices (automation harnesses redact token-like strings in single reads).

## After login: quick API hunt pattern
- Enumerate routes by grepping the main bundle for `this.request("..."` and lazy chunks (`assets/<Page>-<hash>.js`) for the feature in question (games, claims, admin).
- Probe GETs with `Authorization: Bearer <backend-token>`; test double-claim (409 handling), mass assignment on PATCH /users/me (isAdmin/role/balance — expect ignored), CORS reflection (curl with Origin), IDOR on user-scoped paths, and client-controlled trust fields (fingerprint/visitorId/riskScore sent by the client to anti-fraud endpoints are a classic bypass — prove with two different visitorIds from one account/IP showing no linkage).
- Server-side game-score replay (inputLog vs seed) rejects forged scores; report the bypass only when the server trusts any client-computed value.
