# GitLab HackerOne program — candidate profile (DISABLED)

**Activation state: BLOCKED — do not enable this profile or run live-target work from it yet.**

This is a policy-review note, not a verbatim or complete copy of the HackerOne policy. The official HackerOne page is JavaScript-rendered and its full policy/scope could not be independently retrieved in this review. The structured scope is therefore intentionally empty. Current third-party policy/scope mirrors report the public program as open, but they are not a substitute for checking the live HackerOne page.

## Program references

- Official program: https://hackerone.com/gitlab
- Official policy update (2026-01-20): https://about.gitlab.com/blog/gitlab-bug-bounty-program-policy-updates/
- Current policy mirror reviewed 2027-01-02: https://huntdeck.io/programs/hackerone/gitlab?tab=policy
- Current public-scope mirror reviewed 2027-01-02: https://targets.bastet.ai/programs/gitlab/public-scope/
- GitLab password documentation: https://docs.gitlab.com/user/profile/user_passwords/
- GitLab.com identity verification: https://docs.gitlab.com/security/identity_verification/
- GitLab.com 2FA / email OTP: https://docs.gitlab.com/user/profile/account/two_factor_authentication/

## Restrictions that affect Hunter350

1. **Automated scanning reports of any kind are listed as out of scope.** Scanner output, tool alerts, or an AI-generated lead alone must never be treated as an eligible finding or report. A researcher must independently reproduce and verify the security impact; the current policy mirror also states that reports sent from automated tools without verification are disqualifying.
2. GitLab's official January 20, 2026 policy update strongly recommends local GitLab Development Kit (GDK) testing for most security research.
3. For vulnerabilities that require GitLab.com production architecture, GitLab requires test accounts created with a researcher's HackerOne email alias. The current policy mirror says aliases can be used when separate accounts are necessary. This may avoid hCaptcha's OAuth-session export/enrollment problem, but the live HackerOne policy must be checked before using multiple accounts.
4. **GitLab does support password-based accounts**, so the workflow need not depend on exporting Google/GitHub SSO browser sessions. However, GitLab.com requires email verification; password-based sign-ins must complete email OTP verification, and risk-based identity verification may additionally request phone or credit-card verification. Do not assume signup will be frictionless or attempt to evade any verification.
5. The policy mirror warns against disruptive activity, including abuse requests, mass creation of users/groups/projects, and spam-like or high-volume activity.
6. Reports must include reproduction artifacts (screenshots, videos, or logs) demonstrating the issue against the researcher's own GitLab installation. Do not assume Hunter350's production-target telemetry alone satisfies this requirement.
7. No automated report submission, no contacting GitLab outside the official HackerOne workflow, and no use of credentials or accounts not controlled by the researcher.

## Hunter350 operating decision

- Keep `enabled: false`.
- Do not add guessed hosts, wildcard domains, or source repositories to `scope.json`.
- Do not run network reconnaissance, active validation, browser automation, signup, or account enrollment against GitLab while the profile is disabled.
- Local GDK/source-code research can be considered separately after the exact current policy and repository scope are manually verified.
- Before any live GitLab.com work, manually confirm the current HackerOne program is open, retrieve its complete current scope and exclusions, verify whether the planned automation is permitted, and establish the required researcher-owned test-account arrangement.
- Automated scanner findings remain leads only; require human reproduction and the program's required local-installation artifacts before considering eligibility.

**Review date:** 2027-01-02. Recheck the official policy and exact scope immediately before activation.
