# Approved fixture protocol

Hunter350 supports two fixture modes:

1. **Bundled conformance service:** one HTTPS service origin configures all registered class profiles and chain-edge protocol checks automatically.
2. **Researcher-owned class fixtures:** the legacy per-class JSON map remains available for real isolated test applications that implement the documented class-specific behavior.

Neither mode turns fixture results into production vulnerability proof. Fixture-only evidence is kept separate from live findings and report emails.

## Simple one-URL configuration (recommended)

After deploying the bundled service using [the deployment guide](fixture-service-deployment.md), set these two variables on the **existing Hunter350 worker**:

```text
HUNTER350_APPROVED_FIXTURES=https://YOUR-FIXTURE-SERVICE-DOMAIN
HUNTER350_APPROVED_FIXTURE_ACK=I_OWN_OR_HAVE_WRITTEN_PERMISSION
```

The first value is a plain HTTPS origin, not JSON. Hunter350 automatically constructs the `/hunter350/validate` and `/hunter350/chain-edge` routes, generates fixture IDs, selects a current eligible in-scope asset as context, and refreshes the exact scope reference for each program. The selected target URL is context only: the fixture service never requests it.

The ownership acknowledgement is required only when you control the deployed fixture service or have written permission to use it. Do not set it for a third-party service without permission.

## Legacy per-class configuration

Operators with their own class-specific test applications may continue using a JSON object keyed by vulnerability class. Each class entry contains:

- `url`: researcher-owned HTTPS fixture endpoint.
- `fixture_id`: stable fixture identifier.
- `target_url`: actual subject endpoint in current manually supplied program scope.
- `scope_reference`: exact current structured-scope reference.

An optional `chain_edges` array can define class-pair fixture endpoints. The fixture service itself does not need to be a bounty asset. The subject endpoint must remain eligible and explicitly authorized for automation.

## Class profiles

The worker currently schedules authentication, authorization, IDOR, API exposure, SQL injection, NoSQL injection, generic injection, command injection, template injection, XXE, path traversal, DOM XSS, race conditions, business logic, file handling, request smuggling, cache poisoning, cache deception, JWT, OAuth, privilege escalation, information disclosure, prototype pollution, deserialization, WebSocket authorization, CSRF, and HTTP Host-header sink profiles.

Each request is bounded and correlated. It includes the fixed profile name, a unique correlation ID, program handle, scope reference, subject URL as context, and safety flags. The fixture service must reject unsupported profiles and malformed safety declarations.

## Evidence separation

The bundled service is a **protocol and typed-contract conformance harness**. It returns explicitly synthetic observations to verify request binding, typed proof-contract parsing, and fixture-only evidence separation. It does not reproduce real vulnerabilities in a target application, does not contact the subject URL, and does not demonstrate production impact.

A researcher-owned class-specific fixture may exercise a real vulnerability pattern in a disposable isolated application. Even then, a passing fixture proves only that fixture's behavior, not that a production bounty target is vulnerable.

All fixture responses are marked `fixture_only=true` and `proof_origin=APPROVED_FIXTURE_ONLY`. The worker excludes them from production findings and external report emails. Only independently verified live-target evidence can enter the normal report pipeline.

## Chain-edge fixtures

With the single-origin configuration, Hunter350 automatically uses `/hunter350/chain-edge` for class-pair protocol checks after it has independently captured component evidence and refreshed scope for both endpoints. The service receives component identifiers, scope references, and SHA-256 digests—not credentials or raw response bodies.

A fixture chain result is always fixture-only. It does not prove a production dependency or combined impact and cannot upgrade a live chain hypothesis into a bounty finding.

## Safety and operations

- The bundled service makes zero outbound target requests.
- Never use real customer accounts, data, secrets, funds, transactions, shared production caches, host files, private-network access, arbitrary commands, or destructive payloads in researcher-owned fixtures.
- Race and business-logic fixtures must be disposable/resettable.
- JWT/OAuth fixtures must use researcher-owned tokens, clients, and accounts.
- XXE fixtures may use only controlled callback markers; no file or internal-network entities.
- Traversal fixtures may cross only synthetic boundaries; no host filesystem reads.
- Program policy and structured scope are rechecked before fixture calls.
- external report submission remains manual.
