# Hunter-350

A Hookdeck bug-bounty research assistant. GitHub Actions runs a scheduled, low-volume research cycle, checks the published policy, enforces exact host allowlisting, records observations, and can email potential findings for human verification.

**This is an initial monitoring foundation, not a finished vulnerability-discovery engine.** It currently performs one low-rate HTTPS root request per configured host. It does not yet contain authenticated vulnerability checks, deep discovery modules, or an automatic PoC generator. A scanner observation is not a confirmed bounty finding.

## GitHub-only setup

1. Keep this repository on GitHub. No Voroa worker is required.
2. Open **Settings → Secrets and variables → Actions**.
3. Under **Secrets**, add:
   - `SMTP_HOST` = `smtp.gmail.com`
   - `SMTP_PORT` = `587`
   - `SMTP_USER` = your Gmail sending address
   - `SMTP_APP_PASSWORD` = your Google App Password (not your normal password)
4. Under **Variables**, add:
   - `ALERT_TO` = `Ineed2pnaga@gmail.com`
   - `HUNTER_TARGETS` = `api.hookdeck.com,dashboard.hookdeck.com,console.hookdeck.com,outpost.hookdeck.com,api.outpost.hookdeck.com`
   - `HUNTER_ARMED` = `false`
5. Open **Actions → Hunter-350 scheduled research → Run workflow** and choose **test-email**.
6. After the test email arrives, choose **scan** to run one cycle manually. Scheduled runs are set for minute 17 and 47 of each hour (UTC).

Do not set `HUNTER_ARMED=true` until every test account/resource is enrolled and the current program policy has been reviewed. The runner fails closed if policy parsing fails or a blackout is active.

## Scheduling and evidence

GitHub-hosted runners are temporary. Each scheduled run starts fresh and exits after one cycle. Evidence is uploaded as a workflow artifact and retained for 14 days. Download important evidence before expiry. A local `data/HALT` file pauses a run, but does not persist between fresh GitHub-hosted runners; persistent cross-run pause/state storage is not implemented yet.

GitHub scheduled workflows can be delayed and are not an always-on worker. They may be disabled by GitHub in inactive public repositories.

## Authorized scope and safety

Only exact hostnames explicitly allowlisted in `hunter350/scope.py` are accepted:
- `dashboard.hookdeck.com`
- `api.hookdeck.com`
- `console.hookdeck.com`
- `outpost.hookdeck.com`
- `api.outpost.hookdeck.com`

Use only accounts, organizations, resources, API keys, deployments, and synthetic data that you control and have enrolled in the program. Hookdeck-issued deployment/source URLs must be added individually after confirming ownership and authorization. Never test other customers' data, third-party destinations, internal infrastructure, development environments, or excluded services. No brute force, flooding, DoS, destructive testing, or automatic report submission.

The bot does not submit HackerOne reports. You manually verify any potential finding and prepare the PoC/report.

## Local tests

```bash
python -m unittest discover -s tests -v
python -m hunter350 --once
python -m hunter350 --test-email
```

## Policy source

https://hookdeck.com/bug-bounty

The policy can change. The runner refreshes it before each scan and blocks the cycle if required policy sections or blackout dates cannot be parsed.
