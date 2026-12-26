# Manual program library

Add one folder per program. The worker reads only this folder; it does not
connect to HackerOne or any other bounty platform.

Copy the program's current policy/guidelines verbatim into `policy.md`.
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

Supported asset types are `DOMAIN`, `URL`, and `WILDCARD`. Use a wildcard
only when the program explicitly lists that wildcard. Do not translate product
names or mobile-app listings into guessed hostnames. Mark excluded assets with
`eligible_for_submission: false`; do not omit exclusions from the supplied
scope. Every asset needs a unique `reference`, and duplicate asset identifiers
are rejected.

The program must be disabled while files are being prepared. Enable it only
after reviewing the complete policy and exact scope together.
