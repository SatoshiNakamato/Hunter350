# Hunter350 fixture service deployment

The repository now includes a separate, dependency-free Docker service at
`fixture_service/`. It is deliberately isolated from the Hunter350 worker and
never connects to a bounty target.

## Northflank service settings

Create a **Combined** service:

- Name: `hunter350-fixtures`
- Repository: `SatoshiNakamato/Hunter350`
- Branch: `main`
- Build type: Dockerfile
- Build context: `/`
- Dockerfile location: `/fixture_service/Dockerfile`
- Docker working directory: `/`
- Public HTTP port: `8080`
- Health check path: `/healthz`

No environment variables, provider keys, HackerOne credentials, SMTP credentials,
or persistent volume are required by this fixture service. The root `Dockerfile`
continues to belong to the autonomous worker and must not be selected here.

The service uses Python's standard library and the existing typed proof-contract
module. It runs as a non-root user, limits request bodies to 32 KiB, applies a
per-client request rate limit, and makes no outbound requests.

## Worker configuration without per-class JSON

After the service is deployed and Northflank gives it a public HTTPS origin, set
these two variables on the **existing Hunter350 background worker**, not on the
fixture service:

- `HUNTER350_APPROVED_FIXTURES=https://YOUR-FIXTURE-SERVICE-DOMAIN`
- `HUNTER350_APPROVED_FIXTURE_ACK=I_OWN_OR_HAVE_WRITTEN_PERMISSION`

The first setting accepts a single HTTPS base URL (not JSON). Hunter350 expands
it to the class-validation and chain-edge routes automatically. It selects a
current eligible in-scope asset and exact scope reference as context for each
program, rechecking program policy and structured scope. The fixture service
receives that target URL as context only; it never requests it.

The older per-class JSON mapping remains supported for operators who run their
own separate fixtures. Do not add example or placeholder URLs.

## Important evidence limitation

This bundled service is a **protocol and typed-contract conformance harness**.
It returns clearly labelled synthetic observations to verify request binding,
response parsing, proof-contract validation, and fixture-only evidence separation.
It does not reproduce real vulnerability behavior in a target application and
does not demonstrate production impact. It must never be treated as a real bounty
finding. The worker's existing evidence gate must continue excluding fixture-only
results from HackerOne report emails and production findings.

Use real researcher-owned, class-specific sandbox fixtures when you need to
validate actual vulnerability behavior in a controlled environment. The bundled
conformance service is not a substitute for those class-specific environments.
