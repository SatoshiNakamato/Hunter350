# Research knowledge, source provenance, and reuse policy

Hunter350 uses outside projects as research inspiration, not as a license to
copy every repository or import every payload.

## What was learned from the reviewed projects

- **OWASP Juice Shop**: its repository is an intentionally vulnerable training
  application and its root LICENSE is MIT. Hunter350 borrows the high-level
  idea of a broad, class-oriented vulnerability coverage matrix. The new
  resources/knowledge/scenario_catalog.json is original Hunter350 material:
  it contains scenario prompts, safe controls, falsifiers, and evidence
  requirements, not copied challenge solutions or Juice Shop source code.
  The separate *Pwning OWASP Juice Shop* companion guide is identified by its
  own CC BY-NC-ND 4.0 terms; those guide contents are not imported here.
- **Decepticon** (SatoshiNakamato/Decepticon): its checked-in LICENSE is
  Apache-2.0. Its architecture demonstrates specialist agents, fresh context
  per objective, durable event/evidence state, structured orchestration,
  middleware, and separation between management and execution environments.
  These are architectural patterns, not a reason to transplant its full
  LangGraph/Neo4j/LiteLLM/Docker stack into this Python worker. Any future
  source-code adaptation must retain the Apache license, notices, and
  prominent changed-file notices, and separately review third-party files
  and dependencies.
- **AgentsAllTheThings**: the reviewed repository contains useful operational
  patterns: scenario batteries before testing, a ledger for positives,
  negatives, skips and blocks, anomaly records with benign alternatives and
  falsifiers, explicit trust tiers, duplicate checks, privacy-minimized
  cross-engagement lessons, and source-ingestion provenance. A root LICENSE
  file was not present at the reviewed path. A third-party directory listing
  claiming MIT is not a substitute for the author's actual license grant.
  Hunter350 therefore does not copy its code, full documents, skill text,
  payload corpus, or Intel implementation. The knowledge-ledger features here
  are independently authored from general engineering concepts.

## What Hunter350 now persists

The SQLite database is local to the configured research-state volume:

- HUNTER350_KNOWLEDGE_DB, when set; otherwise a sibling
  research-knowledge.sqlite3 is derived from HUNTER350_RESEARCH_STATE.
- Test events are append-only and include program, class, adapter/technique,
  outcome, proof status, evidence tier, live/fixture channel, timestamp, and
  a one-way endpoint fingerprint. Raw endpoint URLs, query values, response
  bodies, credentials, cookies, and PoCs are not copied into the ledger.
- no_signal is deliberately not called negative: a quiet or incomplete
  test is not proof that a vulnerability is absent.
- Fixture observations remain labelled fixture; they cannot become live
  target evidence through this store.
- Reference documents carry a source URL, revision, SHA-256 digest, and trust
  tier. The built-in scenario catalog is tagged hypothesis, not observed
  vulnerability evidence.
- False-positive traps and anomalies preserve the explanation, benign
  alternatives, and falsifier so later research can avoid repeating mistakes.
  Prior tests, lessons, traps, and anomalies require an explicit program
  context; engagement-specific lessons are never returned by an unscoped
  global search. Only general reference documents are globally searchable.
- If the secondary SQLite store is temporarily unavailable, prepared events
  are retained in the existing research-state JSON queue and retried on the
  next validation write. Research is not silently reclassified as clean.
- The worker seeds the original built-in scenario catalog idempotently at
  startup. AI triage retrieves bounded prior-test, false-positive, and
  scenario context for the selected program only; those rows are explicitly
  labelled historical/reference context and cannot authorize a probe or prove
  a finding. No external repository is downloaded, no imported text is
  executed, and no payload is automatically replayed.

## Trust rules

| Tier | Meaning |
| --- | --- |
| observed | A test signal or evidence package was actually observed; it is not automatically a confirmed vulnerability. |
| reported | A third-party report/disclosure, not independently reproduced by Hunter350. |
| hypothesis | A reasoned scenario, planning note, or fixture-derived idea. |
| unverified | Imported or unreviewed reference material. |

The knowledge store does not grant authorization, change HackerOne scope,
override program policy, dispatch a test, increase severity, or upgrade a
finding. Every live action still passes the existing scope, policy, and
class-specific proof pipeline. Nuclei and reference matches remain leads.
Human review and human-only report submission remain unchanged.

## Upstream license checklist

Before any future direct code or corpus reuse:

1. Read the actual repository LICENSE and relevant per-directory notices.
2. Check whether documentation, datasets, images, challenge solutions, and
   third-party components have different terms.
3. Preserve required copyright/license notices and mark adapted files.
4. Pin the source revision and record file hashes and attribution.
5. Do not ingest material whose license is absent, ambiguous, noncommercial
   when the intended use may be commercial, or incompatible with the intended
   distribution.


## XSS reference payloads and versioned research memory

The user-supplied Cuneiform/Unicode-identifier payload is stored in
`resources/payloads/reference_xss_payloads.json`. It is explicitly marked
`UNVERIFIED_MANUAL_ONLY`, `NOT_EXECUTED`, `automatic_replay=false`, and
`live_payload_eligible=false`. The reference loader is separate from the
live-safe payload loader. It is not replayed by the worker, Nuclei, browser
automation, or any upstream tool. A WAF-bypass claim requires independent
browser execution in an isolated fixture and a controlled WAF/negative-control
comparison; a blocked response or reflection alone is not proof.

The versioned, original Hunter350 XSS notes are in
`resources/knowledge/xss_research_notes.json`. Startup seeds them into the
SQLite knowledge store with `unverified` trust and source provenance. When
the selected program's AI triage asks about XSS, these references can appear
as clearly labelled planning context. They cannot authorize tests, upgrade
findings, or trigger payload replay. The JSON file is committed to GitHub so
general research notes survive container replacement; engagement-specific
test history and private evidence remain in the persistent `/data` volume
and are not committed to the public repository.

Research references reviewed include Dalfox's documented context/DOM analysis
and WAF fingerprinting, XSSMaze's isolated benchmark model, and the WAF
Payload Collection's true-positive/false-positive corpus methodology. No
third-party payload corpus or code is copied into Hunter350. The WAF
Payload Collection is GPL-3.0 and its checked-in corpus is treated as a
reference only; review its age and license before any future reuse. XSSMaze
is MIT-licensed and is deliberately vulnerable, so it must be self-hosted and
kept isolated.

X posts were searched for the named Cuneiform technique, but no matching
public post could be independently verified in the available search results.
Hunter350 therefore does not claim that this payload originated from X.
X's Master License Agreement restricts using X Content for machine-learning
or AI training (Section 4.1(k)); this design does not scrape X posts or persist
their content/derivatives as model-training memory. It uses versioned,
independently authored notes and open-source references instead.
