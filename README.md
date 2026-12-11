# Hunter-350

Hunter-350 is a GitHub Actions-based, **read-only HackerOne public bounty-program discovery assistant**. It lists public programs currently accepting submissions, filters to open-scope bounty programs, ranks programs by the lowest explicitly disclosed minimum bounty where available, and emails a digest for your manual review.

**Important:** this version discovers and ranks programs. It is not an automated vulnerability scanner and does not test targets, access program assets, generate proof-of-concept exploits, or submit HackerOne reports. A low bounty threshold does not mean a program is easy or guarantee a reward.

## GitHub setup

1. Open **Settings → Secrets and variables → Actions**.
2. Under **Repository secrets**, add:
   - `HACKERONE_USERNAME` = your HackerOne username (not your email unless that is your username).
   - `HACKERONE_API_TOKEN` = your HackerOne API token.
   - `SMTP_HOST` = `smtp.gmail.com`
   - `SMTP_PORT` = `587`
   - `SMTP_USER` = your Gmail sending address.
   - `SMTP_APP_PASSWORD` = your Gmail App Password (not your normal Gmail password).
3. Under **Repository variables**, optionally add `ALERT_TO` = `Ineed2pnaga@gmail.com`. If omitted, that address is used.
4. Open **Actions → Hunter-350 HackerOne discovery → Run workflow**.
5. Choose **test-email** first. After the test arrives, run **discover**.

The workflow also runs automatically at minutes 17 and 47 of each hour (UTC). It uses the HackerOne Hacker API read-only endpoint `GET /v1/hackers/programs` with Basic authentication. Each run is bounded to at most five pages (up to 500 program records) to avoid excessive API use.

## Ranking and program eligibility

- Only programs marked public, accepting submissions, with open scope, and offering bounties are included.
- Programs with an explicitly returned minimum bounty are sorted lowest first.
- If the API does not expose a minimum bounty, the email says **Minimum not disclosed**; it is never treated as zero.
- API results can change. Open each program's current HackerOne page and read the full policy, structured scope, exclusions, eligibility, and safe-harbor rules before doing anything.
- The program list API may not expose all directory fields (including a minimum bounty). Unknown values are reported as unknown, not guessed.

## Safety

This workflow only retrieves program metadata and sends you a digest. It does not send requests to program assets or run security tests. You must manually verify that you are eligible and that a target is explicitly in scope before testing. No brute force, denial-of-service, destructive activity, testing other users' data, or automatic report submission is implemented.

## Local checks

```bash
python -m unittest discover -s tests -v
python -m hunter350 --discover
python -m hunter350 --test-email
```

No Voroa worker or local Android Termux process is required; GitHub Actions runs the scheduled workflow.

## Official API reference

https://api.hackerone.com/hacker-resources/
