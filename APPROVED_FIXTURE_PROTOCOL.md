# Hunter350 approved fixture protocol v1

## Recommended configuration: one service URL

Deploy the bundled service using [the Northflank guide](docs/fixture-service-deployment.md). Then set these variables on the existing Hunter350 worker:

```text
HUNTER350_APPROVED_FIXTURES=https://YOUR-FIXTURE-SERVICE-DOMAIN
HUNTER350_APPROVED_FIXTURE_ACK=I_OWN_OR_HAVE_WRITTEN_PERMISSION
```

`HUNTER350_APPROVED_FIXTURES` accepts a plain HTTPS origin; JSON is not required. The worker automatically builds the class-validation and chain-edge routes, selects a current eligible in-scope subject asset as context, and rechecks its scope reference. The fixture service never contacts that subject asset.

The acknowledgement must be set only when you own the fixture service or have written permission to use it.

## Legacy configuration

A per-class JSON map remains supported for researchers who operate separate class-specific fixture applications. Each class row uses `url`, `fixture_id`, `target_url`, and `scope_reference`; optional `chain_edges` rows describe class-pair fixtures. The fixture service itself need not be in HackerOne scope, but each subject target must be in current eligible scope and automation must be explicitly allowed.

## Bundled service behavior and limits

The bundled `fixture_service/` application is a protocol and typed-contract conformance harness. It checks bounded JSON requests, validates the declared class profile and safety flags, and returns synthetic typed observations bound to the request correlation ID and fixture ID. It implements both:

- `POST /hunter350/validate`
- `POST /hunter350/chain-edge`

It also exposes `GET /healthz`. The service has no HackerOne or SMTP credentials, performs no outbound network requests, and never contacts `target_url`.

**This service does not reproduce real vulnerabilities in production applications.** Its synthetic responses only verify protocol integration and class-proof contract handling. They are marked `fixture_only` and must never be treated as live bounty evidence. Researcher-owned class-specific sandbox applications are still required to validate actual vulnerability behavior in controlled environments.

All fixture results remain excluded from production findings and report emails. HackerOne submission is always manual.
