# Liquid Web bug bounty program

Source: https://www.liquidweb.com/policies/bug-bounty-program/
Policy revision stated by Liquid Web: September 2026
Checked against the official policy on 2027-01-02.

## I. In scope

Liquid Web continuously seeks to protect its hosting environment and offer the best service to its customers. We offer a bounty for reporting security vulnerabilities that substantially impact the integrity and confidentiality of user data in our hosting environment. We also encourage researchers to submit reports not explicitly outlined in out of scope environments below. Liquid Web, in its sole discretion, shall determine its eligibility, severity, and amount of the reward.

Currently the following environments are considered in-scope. Any subdomain not specified below is strictly prohibited, but we retain discretion to adjust this list. A domain listed without a subdomain refers to the naked domain only, and not its subdomains, unless otherwise specified.

### 1. Liquid Web

- liquidweb.com
- www.liquidweb.com
- api.liquidweb.com
- cart.liquidweb.com
- manage.liquidweb.com
- login.liquidweb.com
- ns.liquidweb.com
- ns1.liquidweb.com
- Applications hosted on Liquid Web’s GitHub
- Liquid Web email servers
- Liquid Web’s Managed WordPress environment

### 2. Nexcess

- nexcess.net
- nexcess.com
- nocworx.nexcess.net
- order.nexcess.net
- portal.nexcess.net
- Nexcess Cloud Managed Environment
- Applications hosted on Nexcess’ GitHub
- Nodeworx and siteworx

### 3. Future Hosting

- futurehosting.com
- my.futurehosting.com

### 4. iThemes

- *.ithemes.liquidweb.com
- WordPress plugins and themes including and not limited to:
  - iThemes Security Pro
  - BackupBuddy
  - Kadence WP
  - Restrict Content Pro
  - iThemes Sync

### 5. The Events Calendar

- theeventscalendar.com
- promoter.theeventscalendar.com
- Applications hosted on the-events-calendar’s GitHub
- All WordPress plugins

### 6. GiveWP

- givewp.com
- wpbusinessreviews.com
- All WordPress plugins

### 7. StellarWP products and environments including but not limited to

- stellarwp.com
- Iconicwp.com
- demos.iconicwp.com
- orderable.com
- my.orderable.com
- fluxcheckout.com
- learndash.com
- support.learndash.com

## II. Out of scope

The following items will not be eligible for bounty unless our implementation has resulted in data leakage or account takeover. Generally anything out of Liquid Web’s control is out of scope, such as our Jira instance hosted on atlassian.net, but we will accept reports regarding our settings that resulted in leakage of sensitive information. Contact Liquid Web if unsure whether an environment is eligible. This list may be updated; review it before engagements.

- Third-party software such as Salesforce, Discourse, Happyfox, or WordPress core.
- High severity CVEs within the last 6 months.
- 0day exploits unless the product is made by Liquid Web brands.
- Configuration and best practices such as SPF/DMARC, missing security headers including CSP, or insecure SSL/TLS ciphers that do not lead to an exploit.
- Information disclosure such as software version, file path, email or IP addresses.
- PoC that solely rely on DNS lookup or HTTP request from tools such as Burp Collaborator or webhook.site.
- Lack of Secure/HTTPOnly flags and CSRF tokens on non-sensitive pages (anonymous form or logout page).
- Clickjacking that does not exist in Liquid Web’s in-scope pages.
- Cross-domain leakage.
- Open redirects, unless the impact is high.
- Email and account policies such as reset method and password complexity.
- Theoretical XSS or Self-XSS attacks without evidence of exploitability, such as input being reflected in response.
- Exploits that require physical access to victim’s device.
- Demo and testing sites.

### Strictly prohibited

- Do not leave any system in an unusable state. Simply leaving a text file to demonstrate access is sufficient.
- Do not test any domain or subdomains not listed above unless authorized.
- Do not perform denial-of-service attacks, including testing of rate limits and brute force.
- Do not perform physical attacks against offices and data centers.
- Do not perform social engineering of the service desk, employees or contractors.
- Do not compromise users’ or employee accounts, including interacting with accounts you do not own.
- Do not exfiltrate any data.
- Do not mass-create accounts or services.

### Automated scanning

Automated scanning tools such as Burp, ZAP, Nessus, OpenVAS etc. are allowed. However, reports generated from scanning tools are not accepted. Be mindful of denial of service when using those tools.

## III. Submitting reports

To submit a bug bounty report, review the program information carefully and send the report to the email address listed on the official policy page. Only one vulnerability per submission. By submitting a report, you represent and warrant that the submission is original and you have the right to its content. Redact private and identifiable information such as credit card numbers, passwords, addresses, etc.

Include:

- The type of security vulnerability in the subject.
- The in-scope environment containing the vulnerability.
- The impact of the vulnerability.
- Step-by-step textual reproduction instructions. Video-only submissions will not be considered.
- Mitigation, if available.

Liquid Web says it will contact the researcher to confirm receipt and asks researchers to follow up if no response arrives within 72 hours. Once confirmed, a bug bounty ID will be provided.

Keep issues confidential during investigation. Do not publicly discuss, imply, or hint at the issue before confirmation and remediation. Failure to maintain confidentiality disqualifies the researcher from rewards and future submissions. The researcher must be the first to disclose the issue. Publication is permitted after confirmation and implementation of a fix, with Liquid Web information redacted.

## IV. Legal

Testing must not affect service availability, violate Liquid Web’s terms of service, or disrupt or compromise data that is not yours.

To be eligible, a researcher must not:
- Be resident in or submit from a country against which the United States, European Union, United Kingdom, Canada, or Australia has issued sanctions, export controls, or other trade restrictions (the policy lists Cuba, Iran, North Korea, Sudan, and Syria as examples).
- Be an individual or affiliated with an entity subject to trade restrictions.
- Be employed by Liquid Web.
- Be an immediate family member of a Liquid Web employee.

The program is void where prohibited by law and subject to applicable laws and regulations. Liquid Web reserves the right to modify or cancel the program at any time.

## V. Rewards

Liquid Web states that it offers bounties for qualifying vulnerabilities and that it alone determines eligibility, severity, and reward amount. The official policy publishes no reward tiers, minimum, maximum, or severity-to-dollar schedule. Do not assume a payout amount.

## VI. Hunter350 scope mapping and runtime limits

The adjacent `scope.json` contains only the explicit DNS names and wildcard hostname published in the policy. It does not invent hosts for product names, managed environments, email servers, or GitHub-hosted applications. Those product/source-code categories remain documented here but are not network-scanner targets until their exact assets and a supported adapter are verified.

The official policy expressly permits automated scanners, but does not expressly grant browser automation or automated active validation. Hunter350 must therefore treat this as scanner permission only: automated scanner activity may run on the enumerated network scope; browser automation and automated active proof validation remain blocked. Scanner output is a lead, not a reportable finding; a researcher must manually assess and validate impact. No external report or email may be submitted automatically.
