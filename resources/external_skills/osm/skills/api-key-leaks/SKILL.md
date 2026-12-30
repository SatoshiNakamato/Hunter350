---
name: api-key-leaks
description: "API key / secret leak hunting. Use when you have access to source, git history, Docker images, JS bundles, or config files that might embed credentials."
metadata:
  user-invocable: "true"
---

# API Key and Token Leaks

## Shortcut
Run trufflehog against the repo/org/image first (it verifies live). Then grep JS bundles, `.env`, `config.*`, and `.git` history for key patterns. Identify which service a found secret belongs to via a regex DB, then validate it with a single API call. A verified, live key is the finding.

## Detection
- Match against known patterns, e.g. `AKIA[0-9A-Z]{16}` (AWS), `AIza[0-9A-Za-z_-]{35}` (Google), `xox[baprs]-` (Slack), `ghp_`/`gho_` (GitHub), `sk_live_` (Stripe).
- False positives: example/placeholder keys (`AKIAIOSFODNN7EXAMPLE`), revoked keys, test keys. Always validate before reporting.

## Payloads
Scan with trufflehog (verifies secrets):
```
trufflehog github --org=TARGET
trufflehog github --repo https://github.com/x/y --issue-comments --pr-comments
trufflehog docker --image TARGET/image
trufflehog filesystem ./src
trufflehog git file://. --since-commit HEAD~500
```
Validate a found key (examples):
```
curl https://api.telegram.org/bot<TOKEN>/getMe
aws sts get-caller-identity          # with the leaked AWS creds in env
curl -H "Authorization: Bearer <TOKEN>" https://api.github.com/user
curl https://slack.com/api/auth.test -d token=<TOKEN>
```

## Bypasses
- Keys split/obfuscated in JS: beautify the bundle, search for `apiKey`, `secret`, `token`, base64 blobs.
- Removed from latest commit but alive in history: scan full git log and old tags/branches.
- Check Wayback/old JS versions for keys rotated out of the current build.

## Escalation & Impact
- Map the key's scope: AWS -> `sts get-caller-identity` then enumerate IAM/S3; Slack -> read channels/files; Stripe -> customer/charge data.
- A single verified high-scope key (cloud creds, payment, PII access) is critical. Prove scope with one read-only call; never pivot beyond authorization.

## Tools
- [trufflehog](https://github.com/trufflesecurity/truffleHog) (`--only-verified` to cut noise).
- [trivy](https://github.com/aquasecurity/trivy) `fs`/`image --scanners secret`.
- [keyhacks](https://github.com/streaak/keyhacks) (how to validate per service), [secrets-patterns-db](https://github.com/mazen160/secrets-patterns-db), nuclei `-t token-spray/ -var token=list.txt`.

## References
- https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/API%20Key%20Leaks
- https://github.com/streaak/keyhacks
