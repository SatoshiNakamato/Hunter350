# Hunter350 scope-first research rule

This is the governing operating rule for every discovery, research, validation, browser, scanner, fixture, and evidence workflow.

## Asset boundary

- The current program's exact, current structured scope is the boundary for target interaction.
- In-scope means the asset is eligible for research; active testing follows the program's published conditions. Out-of-scope means do not send requests, launch scans, run browser actions, validate findings, or generate target-directed PoCs against that asset.
- Re-check the exact asset and scope reference before target interaction. Redirect destinations, related domains, third-party services, discovered hosts, and infrastructure dependencies are separate assets; do not assume they are in scope.
- Scope filtering must happen before network access. Out-of-scope candidates may be recorded as excluded metadata without contacting them.

## Research depth inside scope

- Do not impose arbitrary internal limits on in-scope research: no hard-coded severity ceiling, narrow vulnerability-class allowlist, fixed technique catalogue, arbitrary target-count ceiling, or feature gate that is unrelated to the actual program rules or operational resource management.
- Research all relevant vulnerability classes and investigate complex, authenticated, chained, and high-impact attack paths when they can be evaluated against the exact in-scope asset.
- Do not require a second Hunter350 environment flag, manual feature toggle, or duplicate approval switch after the current program/asset scope and applicable program rules have been established.
- Do not silently downgrade an in-scope asset or finding because its bounty eligibility is false when the program marks it eligible for submission.
- Preserve resumable pagination and transparent resource scheduling. A queue batch size or worker budget may control scheduling, but must not permanently discard eligible targets or vulnerability classes.

## Applicable program conditions and evidence quality

- Apply the program's actual published testing conditions to the relevant asset, including explicit automation prohibitions, request-rate limits, test windows, and prohibited test categories. Do not invent additional restrictions or broaden a program's permission.
- Use controlled, reproducible validation. Avoid destructive changes, denial of service, persistence, credential theft, or unnecessary access to real user data. Stop once sufficient evidence proves impact.
- Distinguish confirmed observations from hypotheses and public intelligence. Never label an unverified lead as a finding or PoC.
- Keep report submission manual. Hunter350 may prepare and email evidence to its owner; it must not submit reports automatically.

## Engineering requirements

- Every workflow must consume the same scope-first rule; no hidden global approval environment variable or duplicate internal permission gate may disable otherwise eligible in-scope work.
- Keep out-of-scope rejection centralized and test it at discovery, immediately before requests, during long-running scans, and before retaining evidence.
- Add regression tests for both sides of the boundary: an in-scope asset proceeds through the relevant workflow without an extra internal toggle, and an out-of-scope asset causes zero target requests.
