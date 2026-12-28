# hCaptcha scope inventory and operating notes

Policy source: https://github.com/hCaptcha/bounties (README on the repository's `master` branch).
Known-issues source: https://github.com/hCaptcha/bounties/issues
Reviewed: 2026-12-28

## Published in-scope categories

The policy explicitly names all three categories below. They are not guesses:

1. **Website and other public endpoints under `hcaptcha.com`**, with the main page linked as `https://www.hcaptcha.com`.
2. **Dashboard**, linked as `https://dashboard.hcaptcha.com/login`.
3. **Any public code** in the `hCaptcha` GitHub organization: `https://github.com/hCaptcha`.

## Machine-readable mapping

- `hcaptcha.com` is an exact apex-domain entry.
- `*.hcaptcha.com` represents the policy's explicit “under hcaptcha.com” subdomain category. The wildcard excludes the apex; the apex is listed separately. It is not an invented unrelated domain.
- `https://dashboard.hcaptcha.com/login` records the exact dashboard entry point published by the policy.
- `GITHUB_ORG_PUBLIC_CODE:hCaptcha` records the explicit organization-wide public-code category. This means public source code in repositories owned by the hCaptcha organization, not GitHub's hosting platform, private repositories, or third-party projects.

The current network-recon pipeline can enforce and research the apex, wildcard, and dashboard URL. It recognizes the GitHub public-code scope as a first-class scope record, but the current scan engine does not yet clone or analyze repository contents. It must report that limitation rather than silently claim that source-code review has happened. Do not convert the organization scope into a web target against GitHub.com.

## Hunter350 execution and communication instructions

- The operator's general authorization does not override hCaptcha's Terms of Service. Do not automatically create researcher accounts: the bounty policy does not expressly authorize account creation, and the Terms require written authorization to register more than one account. The two-account provisioning workflow must remain blocked until that authorization is documented. Never use bots, scripts, or AI to solve, pass, or bypass hCaptcha challenges or verification. Any scanner or browser activity must remain within the published bounty scope and all applicable terms, with bounded request rates. The policy's scanner paragraph specifically warns that scanner output about legacy TLS support can be a false positive; do not report intentional unauthenticated TLS 1.0 support.
- The hCaptcha policy says AI bots must not email hCaptcha to ask whether the program is active or to ask clarifying questions. Hunter350 must not send enquiries, questions, PoCs, reports, or other messages directly to hCaptcha.
- Send PoC drafts, reproduction steps, evidence, questions, blockers, and requests for help to the operator at **Ineed2pnaga@gmail.com** for manual review. This destination is fixed for researcher review messages and must not be overridden by the generic `ALERT_TO` setting.
- A working PoC is required for reports from AI agents not under human direction and review. Prepare the PoC for the operator; do not send it to hCaptcha. Re-review findings at least five times and disclose AI model, version, thinking level, and harness in any report draft.
- If demonstrating an issue could expose another user's data, stop and send the blocker and safe-demonstration question to the operator. The operator decides whether and how to contact hCaptcha through the program's stated reporting channel.
- Never submit a report automatically. The operator evaluates the finding, removes false positives, verifies the PoC and severity, and decides whether to submit.



## Policy restrictions Hunter350 must enforce

- AI agents must not email hCaptcha to ask whether the program is active or to ask clarifying questions; the policy says the page contains all available information.
- AI-agent use must be disclosed at the top of any report, including model, version, thinking level, and harness. Never misrepresent a human's role.
- Independent AI-agent reports are not bounty-eligible. Human-directed AI-assisted reports require human evaluation and removal of false positives. Two obvious false-positive reports permanently disqualify the reporter.
- Human-driven AI-assisted reports below High or Critical are not bounty-eligible. Every AI-agent report needs at least five re-reviews and a working PoC where the agent is not under human direction and review. The PoC must prove the actual security boundary and impact; reject reward-hacked or unreachable claims.
- The policy specifically warns that native-app SDK reports requiring control of native app code and WordPress integration reports requiring implausible server-side code can result in a permanent bounty ban.
- Test only accounts and data controlled by the researcher. Never attack another user's account/data without provable express consent. Ask hCaptcha for help before a PoC that could expose another user's data; do not email for general clarification.
- No premature public disclosure. Keep findings private until hCaptcha confirms the fix.
- Do not perform social engineering. A social-engineering attack scenario may be described but must not be carried out.
- Informational issues, best practices, intentional behavior, and non-vulnerabilities are out of scope.
- Known issues linked from the policy are out of scope. At review time the linked GitHub issue list showed no open issues; re-check the linked list before treating any finding as novel.
- Unauthenticated public endpoints intentionally support TLS 1.0 for legacy-browser compatibility. Do not report that as a vulnerability. Authenticated dashboard and accounts APIs require TLS 1.2+.
- Reports need reproducible steps, an attack scenario, and a clear security-impact explanation. First valid report wins; duplicates are not bounty-eligible.
- Rewards are USD via PayPal or an approved charity donation: Medium, Large, or Critical reports may receive $50–$1,000 depending on severity and scope. Small and best-practice reports are not bounty-eligible.

## Reporting workflow

Hunter350 must never submit reports or email hCaptcha automatically. It may prepare evidence and a draft for the operator. The operator evaluates the finding, removes false positives, verifies the PoC and severity, and decides whether to submit manually. Hunter350 itself must never address email to hCaptcha; all Hunter350 email is for researcher review at Ineed2pnaga@gmail.com.
