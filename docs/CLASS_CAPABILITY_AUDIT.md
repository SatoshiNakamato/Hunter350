# Class Capability Audit (Phase 4)

Classification derived from production code paths, not catalog claims.
`build_capability_snapshot()` (`hunter350/capability_audit.py`) exposes the
same truth at runtime: per-class `category`, `runtime_ready`, `proof_status`,
and `live_signal_checks`.

Categories:

- **A** — genuine live execution with proof capability when configured
- **B** — live signal-only execution (`NOT_PROVEN` signals, never proof)
- **C** — owned/approved-fixture proof only (never live-target proof)
- **D** — static/metadata analysis only
- **E** — metadata/queue only
- **F** — none

| Class | Audit | Production path |
| --- | --- | --- |
| xss | A (browser proof when admission allows) + B | Isolated-browser DOM canary (`hunter350/browser.py`); reflected canary with `reflection_contexts` triage |
| sql_injection | B + C | Live quote-differential canary (negative control, 2 params, confirmation repetition, `NOT_PROVEN`); proof fixture-only |
| cors | B | `CORS_PREFLIGHT` vs `https://hunter350.invalid` |
| open_redirect | B | `OPEN_REDIRECT_CANARY` (owned/`.invalid` targets, never follows) |
| graphql | B | `GRAPHQL_TYPENAME_READ_ONLY` (`__typename` only) |
| http_host_header | B | `HOST_HEADER_ORIGIN_CANARY` (`.invalid` host) |
| cache_deception | B + C | `CACHE_DECEPTION_SUFFIX_CANARY` live signal; proof fixture-only |
| template_injection | B + C | `TEMPLATE_EXPRESSION_CANARY` inert `{{7*7}}` arithmetic; proof fixture-only |
| information_disclosure | B + C | `PASSIVE_HTTP_SECURITY_POSTURE` passive HEAD checks; proof fixture-only |
| authorization | A when two owned identities configured, else C | Owned-token live differential; fixture otherwise |
| idor | A when two owned identities configured, else C | Same owned-token differential |
| api_exposure | A when two owned identities configured, else C | Same owned-token differential |
| ssrf | A when owned callback configured, else C | `H350_SSRF_CALLBACK_URL_TEMPLATE` owned callback observation |
| ssrf_open_redirect_chain | A when owned signals + callback configured | Chain of gated SSRF + open-redirect signals |
| authentication | C | Approved-fixture validators only |
| business_logic | C | Approved-fixture validators only |
| cache_poisoning | C | Approved-fixture validators only |
| clickjacking | C | Approved-fixture validators only |
| command_injection | C | Approved-fixture validators only |
| csrf | C | Approved-fixture validators only |
| deserialization | C | Approved-fixture validators only |
| dom_xss | C | Approved-fixture validators only (live DOM proof runs under `xss`) |
| file_handling | C | Approved-fixture validators only |
| injection | C | Approved-fixture validators only |
| jwt | C | Approved-fixture validators only |
| nosql_injection | C | Approved-fixture validators only |
| oauth | C | Approved-fixture validators only |
| path_traversal | C | Approved-fixture validators only |
| privilege_escalation | C | Approved-fixture validators only |
| prototype_pollution | C | Approved-fixture validators only |
| race_condition | C | Approved-fixture validators only |
| request_smuggling | C | Approved-fixture validators only |
| websocket | C | Approved-fixture validators only |
| xxe | C | Approved-fixture validators only |

Notes:

- No class is classified D/E/F-only in the registry: every catalogued class
  has either a live signal check (B), a configured proof path (A), or an
  approved-fixture validator (C). Fixture execution is never presented as
  live-target evidence (`channel=fixture` in the test ledger).
- `runtime_ready` in the snapshot reflects actual configuration/admission
  (browser preflight, callback template, fixture mapping, program handle),
  not registration. Registration in `live_proof_registry` alone never
  implies runtime readiness.
- Nuclei remains disabled by default (`HUNTER350_NUCLEI_ENABLED` has no
  effect; only the dedicated local opt-in enables it) and is not a live
  execution path for any class above.
