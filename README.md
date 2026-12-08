# Hunter-350

A Hookdeck bug-bounty research assistant. It monitors the published program policy, enforces the explicit target allowlist, runs low-volume non-destructive checks, records evidence, and emails potential findings for human verification.

**It is not an autonomous exploit runner.** It does not brute-force credentials, flood services, perform denial-of-service, access other customers' data, persist access, or test third-party destinations. Hookdeck's policy requires research to use accounts, organizations, resources, and synthetic data you control.

## Current status

This is the initial safe foundation, not a finished vulnerability-discovery engine. It currently provides:
- Exact hostname allowlisting for Hookdeck's published scope.
- Policy refresh and blackout detection.
- Low-rate HTTP/TLS configuration observations.
- Immediate pause when a potentially interesting condition is detected.
- Redacted evidence records and SMTP email alerts.
- A manual-review gate before any authenticated or state-changing tests are added.

A missing security header, TLS observation, or scanner warning is **not** treated as a bounty finding. Hookdeck requires demonstrated impact and a reproducible PoC.

## Authorized scope

Only these hostnames are eligible, and only for resources/accounts the researcher controls:
- `dashboard.hookdeck.com`
- `api.hookdeck.com`
- `console.hookdeck.com`
- `outpost.hookdeck.com`
- `api.outpost.hookdeck.com`

Hookdeck-issued Outpost deployment URLs and Event Gateway source URLs must be added individually after confirming they belong to your own test tenant/organization. The bot does not wildcard these domains. Other Hookdeck domains, MCP early-release services, customer destinations, third-party services, internal infrastructure, development environments, and self-hosted deployments are excluded unless Hookdeck authorizes them in writing.

## Setup

Python 3.11+; standard library only.

1. Copy `.env.example` values into your Voroa environment variables.
2. Configure SMTP using a Gmail App Password (never your normal Google password).
3. Set `HUNTER_TARGETS` only to exact in-scope hostnames/resources you control.
4. Set `HUNTER_ARMED=true` only after enrolling every test account in Hookdeck's bug bounty program.
5. Run `python -m hunter350`.

For local testing, copy `.env.example` to `.env` and export its values manually; the application intentionally does not load dotenv files.

## Email

Alerts go to `Ineed2pnaga@gmail.com`. Configure `SMTP_HOST=smtp.gmail.com`, `SMTP_PORT=587`, `SMTP_USER`, and `SMTP_APP_PASSWORD` as Voroa secrets.

## Data and deployment

The worker writes JSONL evidence to `data/` for local development. Voroa's worker filesystem may be ephemeral across deploys; use a persistent database/object store before relying on long-term evidence retention. Keep one worker replica to avoid duplicate checks.

## Human verification

When a signal is raised, the worker pauses and sends the evidence. The researcher must validate impact using their own enrolled accounts and synthetic resources, then prepare and submit the report manually. The tool never submits reports.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Policy source

https://hookdeck.com/bug-bounty

The policy can change. The worker refreshes it periodically and fails closed if it cannot establish that testing is currently permitted.
