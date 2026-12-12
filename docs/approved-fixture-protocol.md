# Approved fixture protocol

Hunter350 sends active proof requests for advanced classes only to explicitly configured, researcher-owned or explicitly approved fixture URLs. A discovered production endpoint is never substituted for a missing fixture.

## Configuration

Use the existing `HUNTER350_APPROVED_FIXTURES` JSON setting and the existing acknowledgement `HUNTER350_APPROVED_FIXTURE_ACK=I_OWN_OR_HAVE_WRITTEN_PERMISSION`. No additional secret or provider key is required. Each class entry has:

```json
{
  "class_name": {
    "url": "https://your-owned-fixture.example/hunter350/validate",
    "fixture_id": "stable-fixture-id",
    "scope_reference": "exact-current-HackerOne-scope-reference"
  },
  "chain_edges": [
    {
      "url": "https://your-owned-fixture.example/hunter350/chain-edge",
      "fixture_id": "stable-edge-fixture-id",
      "scope_reference": "exact-current-HackerOne-scope-reference",
      "from_class": "authorization",
      "to_class": "privilege_escalation"
    }
  ]
}
```

The example host is a placeholder. Do not configure it unless you control the service and it is itself eligible in the program's current structured scope. The fixture must be HTTPS, public-routable, have no URL credentials/query/fragment, and must not redirect. The program must explicitly permit automation and the exact asset must permit it.

## Class profiles now scheduled

The fixture sweep supports authentication, authorization, IDOR, API exposure, SQL injection, NoSQL injection, generic injection, command injection, template injection, XXE, path traversal, DOM XSS, race conditions, business logic, file handling, request smuggling, cache poisoning, cache deception, JWT, OAuth, privilege escalation, information disclosure, prototype pollution, deserialization, WebSocket authorization, CSRF, and HTTP Host-header sink validation.

Each request carries a class-specific `case_profile`, synthetic-data safety flags, a unique correlation ID, program handle, and scope reference. The fixture must execute that exact profile in its isolated test environment. A response that merely echoes the request is not proof.

## Class response contract

Return HTTP 200 JSON with the same `protocol`, `correlation_id`, `fixture_id`, `class`, `program_handle`, `scope_reference`, and exact `target_url` received in the request. Include:

- `class_proof`: the exact typed fields required for that class in `hunter350/class_proof_contracts.py`, including all required true/false safety assertions.
- `evidence_package`: a complete report package with matching `proof_adapter=approved_class_fixture.v1`, `program`, `target`, `scope_reference`, `validator`, and identical `class_proof`.
- `evidence`: reproducibility, actual security failure, researcher-controlled synthetic data, demonstrated impact, and a concise evidence artifact/impact statement.

The worker independently checks response binding, class proof types, package binding, current policy and structured scope, response size, and the downstream impact/report gate. A fixture response cannot override any local check. A passing fixture proves only the configured fixture behavior; it is not evidence that a production target is vulnerable.

## Chain-edge fixture response

The optional `chain_edges` list is for class-pair edge validation after both components have independently captured proof. Hunter350 refreshes policy and scope for both component endpoints and the edge fixture before sending a request. The request contains only component identifiers, scope references, and SHA-256 digests of the component evidence artifacts—not credentials or raw response bodies.

Return HTTP 200 JSON with matching `protocol=hunter350.approved-chain-edge.v1`, `correlation_id`, `fixture_id`, `program_handle`, and `scope_reference`. Include a `chain_edge` object with exact matching:

- `program`, `from_endpoint`, `to_endpoint`, `from_class`, `to_class`
- `from_scope_reference`, `to_scope_reference`
- `dependency_proven=true`, `combined_impact_reproduced=true`, `reproducible=true`
- non-empty `dependency`, `combined_impact`, and `evidence_artifact`
- `evidence_sha256`: lowercase SHA-256 of the exact UTF-8 `evidence_artifact` string

The assessor separately verifies both component proofs, plan binding, endpoint scope references, dependency claims, combined impact, and artifact digest. This path is explicitly fixture-only. It does not make arbitrary production vulnerability chains universally operational or upgrade a fixture result into a live-target finding.

## Safety and operations

- Never use real customer accounts, data, secrets, funds, transactions, shared production caches, host files, private-network access, arbitrary commands, or destructive payloads.
- Race and business-logic fixtures must be disposable/resettable and prove reset after each run.
- JWT/OAuth fixtures must use researcher-owned tokens, clients, and accounts; no token forgery against live user accounts.
- XXE fixtures may use only a controlled callback marker; no file or internal-network entities.
- Traversal fixtures may cross only a synthetic fixture boundary; no host filesystem reads.
- A fixture must refuse any request that does not match its declared class profile.
- HackerOne submission remains manual. The worker only emails evidence that passes the independent local gates.
