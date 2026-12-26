# Wickr scope inventory — supplied asset table

Source shown by operator: HackerOne Wickr Scope tab, “View changes (Last updated on December 1, 2021)”. The page reports 1–14 of 14 rows and “Assets In Scope 13”. The support host is explicitly out of scope; the remaining 13 rows are in scope.

| Asset name | Type | Maximum severity | Bounty |
|---|---|---:|---|
| www.wickr.com | Domain | Critical | Ineligible |
| Wickr Pro/Wickr Me (all related technical components) (up to) | Other | Critical | Eligible |
| Wickr Pro Windows | Other | Critical | Eligible |
| Wickr Pro OS X | Other | Critical | Eligible |
| Wickr Pro Linux | Other | Critical | Eligible |
| Wickr Pro iOS | Other | Critical | Eligible |
| Wickr Pro Android | Other | Critical | Eligible |
| Wickr Me Windows | Other | Critical | Eligible |
| Wickr Me OS X | Other | Critical | Eligible |
| Wickr Me Linux | Other | Critical | Eligible |
| Wickr Me iOS | Other | Critical | Eligible |
| Wickr Me Android | Other | Critical | Eligible |
| admin.wickr.com | Domain | Critical | Eligible |
| support.wickr.com | Domain | None | Ineligible; out of scope |

## Automation interpretation

The repository's current manual program loader accepts network scope types URL, DOMAIN, and WILDCARD only. It cannot safely turn HackerOne's “Other” assets into network targets. These eleven Other rows are preserved here as exact scope references for offline context, not as authorization to guess hosts, download URLs, API endpoints, package registries, or test targets. They must remain non-actionable until an explicit, testable asset mapping and safe testing method are supplied and reviewed.

The three Domain rows are represented in `scope.json`. The two in-scope domains are exact-host entries, not wildcards. The support domain is an explicit deny record.
