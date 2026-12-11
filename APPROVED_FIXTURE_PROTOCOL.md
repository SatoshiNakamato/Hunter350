# Hunter350 approved fixture protocol v1

This protocol enables live, class-specific validation only against an exact fixture URL
that is both explicitly configured and present in the program's current eligible
structured scope. The worker never substitutes a discovered production endpoint.

## Operator configuration

Set these Northflank environment variables:

- `HUNTER350_APPROVED_FIXTURE_ACK=I_OWN_OR_HAVE_WRITTEN_PERMISSION`
- `HUNTER350_APPROVED_FIXTURES` = JSON object keyed by vulnerability class.

Example shape (replace every placeholder with a real approved in-scope fixture route):

```json
{
  "sql_injection": {
    "url": "https://approved.example/__hunter350__/fixture/sql",
    "fixture_id": "researcher-sql-fixture-v1",
    "scope_reference": "EXACT_HACKERONE_SCOPE_REFERENCE"
  },
  "race_condition": {
    "url": "https://approved.example/__hunter350__/fixture/race",
    "fixture_id": "researcher-race-fixture-v1",
    "scope_reference": "EXACT_HACKERONE_SCOPE_REFERENCE"
  }
}
```

Add entries for any of: `sql_injection`, `nosql_injection`, `xxe`,
`path_traversal`, `command_injection`, `dom_xss`, `race_condition`,
`request_smuggling`, `cache_poisoning`, `cache_deception`,
`file_handling`, `business_logic`.

Do not point this configuration at an ordinary production route. Each route must
be a dedicated fixture endpoint, explicitly owned by the researcher or covered by
written program approval, and listed as eligible in the current HackerOne scope.
The worker fails closed if the acknowledgement, exact scope reference, fixture ID,
policy permission, or HTTPS URL is missing.

## Request

The worker sends one bounded HTTPS POST to the configured fixture URL for a queued
class. It sends a fixed case profile name, fixture ID, random correlation ID, scope
reference, and safety constraints. It does not send the discovered target URL,
credentials, user data, arbitrary SQL, shell commands, file paths, raw XML entities,
ambiguous HTTP framing, or cache-poisoning headers. The fixture service implements
the class-specific test internally against synthetic resources and must reset any
mutable fixture state.

The endpoint must return JSON with this envelope:

```json
{
  "protocol": "hunter350.approved-fixture.v1",
  "correlation_id": "exact-request-correlation-id",
  "fixture_id": "exact-configured-fixture-id",
  "program_handle": "exact-program-handle",
  "scope_reference": "exact-configured-scope-reference",
  "target_url": "exact-configured-fixture-url",
  "class_proof": {
    "fixture_id": "exact-configured-fixture-id"
  },
  "evidence": {},
  "evidence_package": {
    "proof_adapter": "approved_class_fixture.v1",
    "program": "exact-program-handle",
    "target": "exact-configured-fixture-url",
    "scope_reference": "exact-configured-scope-reference",
    "validator": "sql_injection",
    "class_proof": {},
    "evidence": {}
  }
}
```

The `class_proof` object must satisfy the exact fields and safety invariants in
`hunter350/class_proof_contracts.py`. The package's class proof must exactly equal
the top-level proof. The package must also satisfy the common impact gate and
class-specific gate in `hunter350/validators.py`. A generic `success: true` is
not accepted. The worker binds the response to the random correlation ID, fixture
ID, program, target URL, scope reference, and class, then hashes the bounded response.

## Class profiles

| Class | Required fixture behavior |
|---|---|
| SQLi | deterministic true/false differential over synthetic rows |
| NoSQLi | operator-semantics differential over synthetic documents |
| XXE | synthetic entity resolution with unique controlled callback; no file/network entity |
| Path traversal | synthetic boundary marker only; no host file access |
| Command injection | fixed non-sensitive fixture marker; no caller-supplied command/output |
| DOM XSS | source-to-sink trace plus isolated inert DOM marker |
| Race condition | bounded concurrency, synthetic invariant, repeatable reset |
| Request smuggling | front/back parser disagreement inside isolated protocol fixture |
| Cache poisoning | unique cache key and two controlled fixture clients |
| Cache deception | synthetic private resource in disposable cache |
| File handling | generated synthetic file in approved upload/retrieval flow |
| Business logic | synthetic state invariant, pre/post snapshots and reset |

## Evidence and limitations

A fixture result proves only the behavior of the configured fixture endpoint. It is
not evidence that another production endpoint is vulnerable. The fixture endpoint
itself must be the in-scope asset under test, or the program must explicitly approve
the test route as representative. Findings remain subject to the existing evidence
gate and manual report review. HackerOne submission is never automated.

No fixture endpoints are bundled or fabricated by this repository. Missing fixture
configuration is reported as `NO_APPROVED_FIXTURES_CONFIGURED`, not as a clean scan.
