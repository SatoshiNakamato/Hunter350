# Cross-domain bug-bounty skills and reportability

Hunter350's reusable agent skills are structured technique tips in `resources/research_tips/*.json`. They are hypothesis-generation guidance, not authorization, vulnerability proof, or automatic report approval.

## Always-on skills

`resources/research_tips/00_core_bug_bounty_skills.json` supplies two always-on skills to every AI triage page, with remaining prompt slots reserved for class-specific tips:

1. **Issue-domain sweep:** security/privacy; business logic and workflow invariants; data integrity and correctness; UX/accessibility; performance/reliability; integrations/contracts; and content accuracy/rendering.
2. **Program-rule reportability preflight:** evaluate current program policy, exact scope, asset instructions, exclusions, rate/test limits, safe harbor, impact thresholds, bounty/submission eligibility, duplicates, and whether non-security quality reports are accepted.

The eight domain tags (including functional correctness) are recorded on each AI recommendation as `issue_domain`. The AI can also provide an advisory `reportability` label and short rule basis. These remain hypothesis metadata: the existing evidence pipeline still independently requires current scope and policy, reproducibility, demonstrated security impact, researcher-controlled data, artifacts, and manual review. Non-security UX/content/compatibility issues are not treated as bounty reports unless current rules explicitly accept them or the demonstrated impact meets a stated program criterion. Report submission remains manual.

## Safety and accuracy

- A bug may be real without being in scope, security-impacting, or bounty-eligible. Keep those determinations separate.
- Current exact structured scope and program/asset rules control. If unavailable or ambiguous, reportability is `POLICY_UNCLEAR`; do not infer permission or eligibility.
- Tests involving workflows or data use only researcher-owned accounts and synthetic records. Performance checks are passive or minimally bounded; no load testing or intentional service degradation.
- User-facing issues require reproducible steps, platform/browser/locale/accessibility context where relevant, expected-versus-observed behavior, and a concrete consequence.
- Tips and model recommendations are not evidence. Claims still pass independent validators and the manual report gate.

## Public skills and references reviewed

Searches of public GitHub repositories on 2026-12-20 found:

- [YangTech-gh/Awesome-Bug-Bounty](https://github.com/YangTech-gh/Awesome-Bug-Bounty) — an MIT-licensed multi-agent skill repository with methodology, vulnerability-type, and business-logic knowledge. Its content is third-party and untrusted. Hunter350 does not install or execute it; the cross-domain coverage and cautious reportability concepts here are a native, scope-first adaptation, not a vendored copy.
- [OWASP Web Security Testing Guide](https://github.com/OWASP/wstg) — a comprehensive open testing guide under CC BY-SA 4.0. It supports security test planning but does not decide the acceptance rules of any specific bounty program.
- [OWASP ASVS](https://github.com/OWASP/ASVS) — a verification standard useful for organizing security checks; it is not a substitute for program scope or a bounty eligibility policy.

Imported public content must be reviewed for license, provenance, safety, and context. Never execute third-party PoC code or treat a public checklist as target authorization.
