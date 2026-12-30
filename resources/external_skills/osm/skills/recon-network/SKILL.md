---
name: recon-network
description: Find the address space a company owns and what runs there. Use when recon starts from a company name or AS number, or when DNS shows a network that isn't a cloud.
---
# Networks

**Purpose.** Own address space holds what never moved to the cloud: remote access, firewalls' web pages, old servers.
**Before.** A name, an AS number or a domain. **Output:** confirmed networks and ranges, and live services in them.
**Tools:** `recon_lookup` asn, related, ranges, ports, dns; `recon_probe`, `recon_ports` in scope.

## Procedure
1. `asn` with the company's name. A match is a candidate: "Acme" is also a bakery.
2. Nothing? `dns` of the main domain and read **every** record. Site at Amazon, mail in "Dept of Something": search `asn` for that holder.
3. `related` for each confirmed one: subsidiaries and bought companies. Another brand there: `certs` on its likely domain. This is where
   web servers survive that nobody turned off.
4. `ranges`, then `ports` on parts of them: what Shodan already saw, without touching it. Start where the map shows hosts.
5. In scope only: `recon_probe` on a /26 at a time. The names in certificates on those addresses are hosts you didn't have.
6. In scope and worth it: `recon_ports`, a few hosts at a time. It finds the open ports first, then asks only those what they are.

## Decide
- Cloud, CDN or hoster as holder: the network isn't theirs. Never list its other addresses.
- Ports 22, 3389, 8443, 10443, 9090 or a VPN's page rank above another 443.
- Many addresses, same page: one is enough.
- Shodan knows nothing: that isn't "closed".

**Validate:** `recon-ownership` for each network. **When it fails:** small and cloud-born companies have no network. Say so and go on with domains.
**Done when** each confirmed network had `related` and `ranges`, and its ranges were looked at or named as out of scope.
**Next:** `recon-triage` for web pages, `cve-exploits` for a product with a version.

After Jason Haddix (company name to ASN, the mail server trick, related ASNs, quiet port data first, nmap only on open ports).
