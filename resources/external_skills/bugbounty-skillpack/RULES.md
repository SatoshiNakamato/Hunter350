# RULES.md — Rules of Engagement

These rules apply to every engagement run with this skill pack. They are the operating
guardrails that keep autonomous bug-hunting legal, safe, and useful. Where a program's
policy is stricter than a rule here, the program policy wins.

## 1. Authorized testing only
- Test ONLY assets explicitly listed in the program's scope, under its safe-harbor/ROE terms.
- No testing against systems you do not have permission to test. No out-of-scope assets,
  no third-party services the target merely uses, no social engineering outside program rules.
- When permission is unclear, ask the program first; if there is no answer, don't test.

## 2. Payment guard
- NEVER make a deposit, subscription purchase, or real credit/card payment to unlock a
  target, trial, or submission channel. If signup/trial activation demands money or a real
  card, STOP and skip the target — a finding is never worth spending real money to obtain.
- Gating discovered inside a paid tier is product design, not a vulnerability.

## 3. KYC guard
- Never submit identity documents (ID, passport, selfie, proof of address) as part of
  testing or account creation. If a flow demands KYC to proceed, stop, document the wall,
  and move on. KYC at payout time is handled by the human report owner, not the agent.

## 4. Submission hold
- Findings are verified and written as paste-ready reports (split by form field), then HELD.
- The agent NEVER submits, emails, or posts a report to a platform. Submission happens only
  when the human report owner explicitly approves that specific report.
- Before any eventual filing, re-verify the finding (re-run the PoC; check whether the code
  changed) — held findings decay.

## 5. Verification before claim
- Re-run the PoC twice before writing a report.
- Use differential testing across identities: anonymous vs authenticated, low-priv vs
  high-priv session, own account vs second test account. A finding that reproduces only
  under one identity is usually a scoped permission boundary, not a bug.
- No report claim without an exact, reproducible HTTP request and response evidence.

## 6. Autonomous-mode rotation
- When operating unattended, do not idle on blockers that require a human (email relay,
  dashboard click, phone signup, captcha). Document the blocker and rotate to another
  track/target.
- Cap retries: 2 failed attempts at a challenge/login, then stop and schedule or delegate.

## 7. Credential hygiene
- Store any program-issued credential in a chmod-600 env file; never echo it into logs or
  chat after the first storage.
- Revoke every credential, token, and test object minted for a hunt before closing the
  round; record revocations in the fact-sheet.
- Prefer revocable credential types (API keys, implicit-flow OAuth tokens) over passwords.

## 8. Testing hygiene
- Respect documented rate limits, identification headers, and automation bans — violating
  testing policy voids rewards and the authorization.
- Parameter tampering on money flows only on your own test account, with minimal amounts;
  if a tampered response indicates success, STOP and document — never repeat or cash out.
- No destructive actions (DELETE, key rotation) against other users' objects; use the
  no-mutation write-authz test instead.

## 9. Attribution and licensing
- This pack is derived from open-source skills under MIT/CC-BY-SA licenses (see each
  SKILL.md footer). Respect their attribution and share-alike terms.
