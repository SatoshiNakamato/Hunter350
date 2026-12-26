# Wickr security research policy snapshot

- Program: Wickr
- Primary policy URL: https://hackerone.com/wickr
- Snapshot checked: 2026-12-26
- Source limitation: the official page is JavaScript-rendered and did not expose its policy text to this capture. This conservative snapshot was cross-checked against public program-policy mirrors. Recheck the official policy before each new research campaign and replace this file if it changes.

## Authorization boundary

This folder enables automated web research only for the concrete web assets listed in `scope.json`. The published program lists additional Wickr Me/Pro client applications and related technical components, but those non-host assets are not represented as machine-testable URLs here. Do not infer download URLs, API hosts, package identifiers, or additional domains from product names. They require a separately reviewed manual scope entry before any automated interaction.

The published scope identifies:
- `admin.wickr.com`: in scope and bounty eligible.
- `www.wickr.com`: in scope, but not bounty eligible.
- `support.wickr.com`: explicitly out of scope.

No other subdomain, sibling service, IP address, or third-party service is authorized by this file.

## Testing rules

1. Research must concern technical security vulnerabilities in Wickr software.
2. Social engineering is prohibited, including phishing, vishing, and smishing.
3. Do not conduct post-exploitation. Do not modify or destroy data, interrupt or degrade services, or perform denial-of-service testing.
4. Do not access, alter, retain, or disclose real users' data. Use only accounts and data you own or that Wickr has expressly provided for testing.
5. Do not target common Wickr email aliases such as support@, sales@, or info@.
6. For blind XSS or SSRF-style testing, use only callback domains and infrastructure controlled by the researcher. Never probe internal, metadata, loopback, private-network, or third-party destinations.
7. Automated tools must remain at or below the published limit of five requests per second. Hunter350 should use a more conservative rate and stop immediately on instability, throttling, or unexpected impact.
8. Do not test deprecated client/browser versions or test environments without direct customer or service impact.
9. Do not publish or share findings, details, or descriptions without Wickr's explicit authorization.
10. Provide reproducible evidence and one vulnerability per report unless chaining is necessary to demonstrate impact. Duplicate issues or multiple symptoms of one root cause should not be represented as independent findings.

## Explicitly out of scope

- `support.wickr.com` (also denied in structured scope).
- Clickjacking on pages without sensitive actions.
- Unauthenticated logout/login CSRF.
- Missing SPF, DKIM, or DMARC records.
- Attacks requiring MITM or physical access to a user's device.
- Vulnerabilities requiring deprecated client/browser versions.
- Issues on test environments without direct customer or service impact.
- Known vulnerable libraries without a working proof of concept.
- CSV injection without a demonstrated vulnerability.
- Missing SSL/TLS best practices alone.
- Any activity that could disrupt service, including DoS.
- Content spoofing or text injection without an attack vector or ability to modify HTML/CSS.
- Lack of a client logout option in SSO mode.
- Zero-days or CVEs publicly disclosed within the past 30 days.
- Operational-security findings such as leaked employee credentials or business documents are not bounty-eligible under the published policy.

## Evidence and disclosure

Public PoC references are hypotheses only, never proof. Demonstrate impact using researcher-controlled accounts and data, preserve minimal redacted evidence, and stop before post-exploitation or access to another person's information. Do not publish findings. Hunter350 may prepare an evidence email for operator review but must not submit reports automatically.

## Conservative interpretation

If the official policy or current scope cannot be rechecked, if an instruction conflicts with this snapshot, or if authorization is ambiguous, pause target-facing activity. The stricter restriction prevails. This file is a dated operator-supplied snapshot, not a live policy feed.
