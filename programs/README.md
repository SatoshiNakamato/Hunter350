# Manual program library

Add one folder per program. The worker reads only this folder; it does not
connect to any bounty platform.

Preserve the program's current policy/guidelines verbatim in `policy.md` when redistribution permits. If the full text cannot be included, record the official source URL, policy revision, checked date, and a conservative summary of every relevant permission and restriction; do not broaden authorization beyond the published policy.
List only explicitly authorized assets in `scope.json`. Use one folder per
program, named with lowercase letters, digits, hyphens, or underscores.

Before enabling a program, verify the supplied policy permits the intended
activity. The worker fails closed when policy/scope files are missing,
malformed, empty, or contain ambiguous asset entries. A folder entry is not
proof of authorization: keep the source URL and date in program.json.

See `template/` for the required file layout. Do not place credentials,
cookies, API tokens, or private user data in this directory.

## Scope file format

Replace the empty template `scope.json` with a JSON array. Each row must
explicitly identify an asset and its eligibility:

```json
[
  {
    "asset_type": "DOMAIN",
    "asset_identifier": "app.example.com",
    "reference": "app-domain-001",
    "eligible_for_submission": true,
    "eligible_for_bounty": true,
    "instruction": "Only non-destructive testing; no account takeover attempts.",
    "max_severity": "high"
  },
  {
    "asset_type": "URL",
    "asset_identifier": "https://app.example.com/api/",
    "reference": "api-path-001",
    "eligible_for_submission": true,
    "eligible_for_bounty": false,
    "instruction": "Read-only checks only."
  }
]
```

Supported network asset types are `DOMAIN`, `URL`, and `WILDCARD`. Use a wildcard
when the policy explicitly authorizes a domain category such as public endpoints
“under example.com”; list the apex separately because `*.example.com` excludes
it. Do not translate product names or mobile-app listings into guessed hostnames.

`GITHUB_ORG_PUBLIC_CODE` is a source-code-only scope type for a policy that
explicitly authorizes any public code in a named GitHub organization. It is a
scope record, not a web target: the network-recon engine must not probe GitHub.com
or treat the organization profile as an application. Until a dedicated source
code adapter is available, the worker must report this category as recognized
but not yet code-reviewed.

Mark excluded assets with `eligible_for_submission: false`; do not omit
exclusions from the supplied scope. Every asset needs a unique `reference`, and
duplicate asset identifiers are rejected.

The program must be disabled while files are being prepared. Enable it only
after reviewing the complete policy and exact scope together.
