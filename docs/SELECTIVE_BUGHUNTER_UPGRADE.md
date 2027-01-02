# Selective bug-hunting capability upgrade

Hunter350's bug-hunting capabilities were compared against the public
Claude-BugHunter methodology bundle (elementalsouls/Claude-BugHunter:
MIT-licensed code, CC BY 4.0 skill content). Only genuinely missing ideas
were integrated, independently implemented in Hunter350's existing
architecture. No skill text, prompts, or code were copied, and no new
dependencies were added.

## Comparison matrix

| Capability | Already in Hunter350 | Partially implemented | Genuinely missing | Integrated |
|---|---|---|---|---|
| Attack-chain correlation (A) | Validated-only chains, combined-impact severity requires separate evidence, no auto-escalation (`vulnerability_chaining`, `chain_planner`, `chain_executor`) | — | Failed-chain records with reasons | `explain_chain_rejections()` names every rejected edge and why |
| Playbooks (B): XSS/injection, IDOR/BOLA, OAuth/session, race, business logic, API authorization | 34 class specs with typed proof contracts (`class_validators`, `class_proof_contracts`, `authz_matrix`) | — | CAPTCHA enforcement, account recovery, rate limiting contracts | Three fixture-only contracts added (34 → 37 classes) |
| Playbooks (B): smuggling/SSRF | Fixture-only contracts; live smuggling is never sent (`request_smuggling`, SSRF callback contracts) | — | — | Unchanged (already authorization-safe) |
| Finding-validation gate (C) | Evidence gate, class qualification, report validation (`impact_gate`, `class_validators`, `reporting`) | No unified question gate; no layer-ordering guard; no two-account downgrade | PASS/KILL/DOWNGRADE/CHAIN REQUIRED classification | `classify_finding()` 7-question gate on top of the existing evidence gate |
| Regression & coverage memory (D) | Append-only test ledger, per-(endpoint, class) latest status, false-positive/anomaly records (`research_knowledge`) | No visible gap list; skip reasons only inside raw status | Coverage-gap report with retained reasons; opt-in staleness | `KnowledgeStore.coverage_gaps()` |
| Evidence quality & privacy (E) | Text redaction, URL query stripping, hash-only endpoint retention | Quoted secrets with spaces leaked their tail; no HAR handling; retractions dropped silently | Quoted-value redaction, HAR sanitization, retraction appendix | `reporting.redact` quoted pass; `sanitize_har()`; `render_retraction_appendix()` |
| Target policy enforcement (F) | Structured JSON scope, fail-closed policy parsing, hCaptcha restrictions (no accounts, no vendor contact, no AI PoC submission) | — | — | Unchanged; the new CAPTCHA contract explicitly forbids solving or replaying real challenges, including hCaptcha's own |

## Deliberately not adopted

- **The 88-skill prompt bundle and slash-command apparatus.** Hunter350 is
  an autonomous worker with its own class registry, not a Claude Code
  skill installation. Importing prompts would duplicate the registry.
- **Automatic severity scoring.** Chain severity still requires separate
  combined-impact evidence checked against the program rubric; nothing in
  this upgrade assigns scores.
- **Stack-signature attack metrics and cloud/identity attack matrices.**
  Out of scope for the current program and a poor fit for the 512 MiB
  worker; existing contextual learning covers prioritization.
- **Markdown scope parsing.** Hunter350 scope is structured JSON with a
  fail-closed loader; parsing prose headings would weaken, not improve,
  enforcement.
- **Live CAPTCHA/rate-limit probing patterns.** The corresponding
  contracts qualified fixture-owned evidence only and list real-challenge
  solving, credential stuffing, and third-party targeting as prohibited
  methods.

## Licensing note

The underlying ideas (question gates, coverage caveats, quoted-value
redaction, HAR hygiene, retraction retention) were re-implemented
independently in Hunter350 code and tests. No Claude-BugHunter text or
code is reproduced in this repository beyond these concepts.
