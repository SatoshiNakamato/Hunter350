# hCaptcha asset review — pending explicit scope mapping

Source: https://github.com/hCaptcha/bounties
Policy reviewed: 2026-12-28

The published policy describes:
- The website and other public endpoints under `hcaptcha.com`, with
  `https://www.hcaptcha.com` as its main-page example.
- The dashboard at `https://dashboard.hcaptcha.com/login`.
- Public code at the hCaptcha GitHub organization: `https://github.com/hCaptcha`.

This program is intentionally **disabled** and `scope.json` is empty.
The policy describes broad asset categories but does not provide a complete
machine-readable asset inventory or an explicit wildcard declaration. Do not
infer additional hostnames, enumerate organization repositories as authorized
targets, or interact with assets until each target is explicitly mapped and
reviewed against the current policy. Add only exact authorized DOMAIN, URL, or
WILDCARD entries to `scope.json`; use WILDCARD only if the program explicitly
authorizes that wildcard.

Before enabling:
1. Confirm exact in-scope hosts and public-code repositories.
2. Record exclusions and known issues from the program's current source.
3. Verify intended testing is permitted and use only researcher-controlled
   test accounts and data.
4. Keep this program disabled until policy and scope are complete.
