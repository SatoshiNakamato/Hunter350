# Liquid Web bug bounty policy — runtime authorization summary

- Official source: https://www.liquidweb.com/policies/bug-bounty-program/
- Policy revision shown by Liquid Web: September 2026.
- Last checked against the official page: 2027-01-02.
- This file is a concise runtime summary, not a substitute for the full live policy. Re-check the official source before each engagement and whenever the program changes.

## Program and reward model

Liquid Web offers discretionary bounties for qualifying vulnerabilities that substantially affect the integrity or confidentiality of user data in its hosting environment. Liquid Web determines eligibility, severity, and payout at its discretion.

**Published reward schedule:** none. The official policy lists no severity tiers, minimum, maximum, or dollar amounts. Hunter350 must not infer or promise a payout.

## Scope boundaries

The official policy enumerates exact domains and subdomains and says any subdomain not explicitly listed is prohibited. A domain listed without a subdomain means the apex only. The network scope in the adjacent `scope.json` is restricted to the exact hostnames and the one explicitly published wildcard copied from that list.

The official policy also includes product/service categories that are not necessarily DNS hosts: Liquid Web and Nexcess GitHub-hosted applications, email servers, managed WordPress environments, Nexcess Cloud Managed Environment, Nodeworx/siteworx, named WordPress plugins/themes, and product ecosystems. Hunter350 does not invent hostnames for these categories. They are documented by the official policy but are not network-scanner targets in this program entry until exact assets and a supported adapter are verified.

## Scanner permission and activity boundary

Published policy extract (12 words): “Automated scanning tools such as Burp, Zap, Nessus, OpenVAS etc. are allowed.”

The policy also says scanner-generated reports are not accepted and warns researchers to avoid denial of service. This is scanner permission, not blanket permission for browser automation, automated active validation, exploitation, account creation, or intrusive testing. Hunter350 may run scanner activity only on the explicitly enumerated network scope. Browser automation and automated active proof validation remain blocked unless Liquid Web publishes broader permission.

A scanner result is only a lead. A researcher must manually review and validate any candidate, establish real impact, and prepare reproducible textual evidence. No external report or email may be submitted automatically.

## Prohibited activity and exclusions

The official policy excludes or restricts, among other things:

- Third-party services/software outside Liquid Web's control (examples include Salesforce, Discourse, Happyfox, and WordPress core), except where Liquid Web's own implementation causes sensitive leakage or account takeover.
- Recent high-severity CVEs from the preceding six months; zero-days unless in Liquid Web-branded products.
- Configuration/best-practice observations without exploit impact; basic information disclosure; callback-only DNS/HTTP proofs; low-impact cookie/CSRF/clickjacking issues; cross-domain leakage; low-impact open redirects; password-reset/password-complexity policy issues; theoretical or self-XSS without exploit evidence; physical-access exploits; demo/testing sites.
- Denial of service, rate-limit testing, brute force, physical attacks, social engineering, compromising other users' or staff accounts, data exfiltration, testing of unlisted hosts, and the published restriction: "Do not mass create accounts or services."

Do not leave systems unusable. Testing must not affect service availability, violate terms, or disrupt or compromise data that is not yours. Maintain confidentiality until the issue is confirmed and fixed; the policy requires the researcher to be the first to disclose. Reports are sent by the researcher to the contact address on the official policy page, one vulnerability per report, with impact and step-by-step textual reproduction instructions. Hunter350 does not send reports.

## Eligibility

The policy excludes people resident in or submitting from countries subject to specified US, EU, UK, Canadian, or Australian sanctions/export controls/trade restrictions, as well as Liquid Web employees and their immediate family. It is void where prohibited and subject to applicable law. Eligibility must be checked by the researcher; this program entry does not make a legal eligibility determination.

## Runtime scope mapping

Only the explicit network assets in `scope.json` are eligible for Hunter350 network scanning. Wildcards are not expanded or guessed. Product names, GitHub-hosted applications, email infrastructure, and managed environments are not translated into guessed network targets. If the official policy changes, disable this program until policy and scope are reviewed together.
