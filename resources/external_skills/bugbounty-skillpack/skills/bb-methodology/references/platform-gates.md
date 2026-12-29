# Platform & submission gates — quick reference

## Sherlock
- Every submission requires a flat ~$250 USDC deposit from the researcher's balance.
- Deposit is returned when the report is judged valid; forfeited when judged invalid/low quality.
- Severity picker asks Critical/High/Medium/Low up front — pick per the program's own severity definitions (programs override Sherlock defaults).
- Submission requires account + email verification; KYC is NOT a pre-menu — it is triggered only after a High/Critical report is accepted, as part of payout.
- Because of the deposit, triage quality is high but a cash-strapped researcher is locked out: check deposit before choosing where to hunt.

## HackenProof
- No flat platform deposit. Two gates, both per program:
  1. Reputation gate: programs require 50–150 reputation points to submit at all.
  2. Paid submission: $5–10 fee set by the program owner, deducted from balance.
- Fee is FULLY REFUNDED if the report is valid OR a duplicate of a valid issue (duplicates are not penalized).
- Free reputation: completing the researcher profile pays up to 80 points (avatar 30, country 10, bio 20, social 20) — enough to pass the 50-point gate on entry-level programs with zero cash.
- Report points: Low +10/20, Medium +30, High +50, Critical +100, Duplicate +5, Informative +2; N/A −10, Spam −20. Hacker score = reputation + bounty/100.
- Bootstrap path: complete profile (free 80 pts) → entry program at 50-pt gate with $5 fee → first accepted report unlocks the 100–150-pt programs with larger pots.
- Scope tip: freshly launched programs with 0 submissions are the best EV; many program pages state the exact attack question to answer — read it as the hunting brief.

## White-box SDK/source audits (Sherlock-style programs)
- Pin the exact commit from the program page; later versions are out of scope until the page names them.
- Read the program's prior-findings/known-issues doc first; cross-check every candidate against its 'remaining limitation / deferred' lists before counting it as novel.
- Fan out parallel audits over disjoint code paths (hosted/API path, local path, execution/adapters); have each agent read the known-issues doc first.
- Build the PoC as a runnable test INSIDE the target repo, reusing its own test fixtures and helpers — a test that passes against the pinned commit is the strongest possible evidence. Iterate: if the PoC is rejected, log the SDK's actual error message and fix the PoC's request shape, not the finding.
- Verify 'documented exception' claims before filing: an undocumented behavior may be an intentional design decision listed in the program page's design-decisions section — check there before claiming a bypass.

## General cross-platform rules
- First valid report wins on nearly every platform; duplicate-sharing formulas (e.g. audit contests) still pay later reporters less, so speed matters once a finding is verified.
- KYC/sanctions screening happens at payout time, not registration — on most platforms there is no KYC menu until a reward is accepted.
- Researcher API keys for black-box targets are usually issued via a designated channel (e.g. Telegram) quoting your platform handle; never use that channel to discuss findings.
- When testing limits are documented (rate limits, required identification headers, 'no automated fuzzers'), copy them into the working notes and follow them exactly — violating testing policy voids rewards.
- Keep held (unsubmitted) findings documented with: pinned commit, PoC file path, paste-ready report, and a re-verify step (check whether the code changed) before eventually filing.
