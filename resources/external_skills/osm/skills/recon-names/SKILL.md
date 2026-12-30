---
name: recon-names
description: Read host names for what they give away. Use when recon brought a long list of subdomains and you must find the odd, old or forgotten ones, or guess names that no source lists.
---
# Reading names

**Purpose.** Nobody makes a subdomain for nothing: it stands for a product, a team or a purchase.
**Before.** `certs` and `subdomains` were asked. **Input:** the names. **Output:** a short list to look at, and hypotheses.
**Tools:** `recon_map`, `recon_lookup dns`, `recon_note`.

## Procedure
1. **Sort by what they say.** Tools of developers (jira, jenkins, git), environments (dev, stage, uat), old (legacy, old, v1),
   control (admin, config, vpn, api), a brand you don't know.
2. **Find the odd one out.** One host in another network than its siblings. One in another naming style. One with a person's, a
   project's or another company's name. Deep names such as `item-shop.dev.eu.acme.test`.
3. **Ask who knows it.** Only one source: first in line. Certificate ran out but it still resolves: perhaps forgotten.
4. **Read the pattern.** `api1`, `api3`: is there `api2`? `shop` and `shop-dev`: is there `pay-dev`? A site code (`fra`, `nyc`): which are missing?
5. **Check guesses** with `dns`, a few at a time. osm compares with a random name: a wildcard zone confirms nothing.
6. **Follow a brand.** An unknown word that comes back in several names may be a product or a bought company: `certs` on its likely
   domain, then `recon-ownership`.

## Decide
- Private address in public DNS: no target from outside, but the name tells about the inside. Note it.
- An alias to something that doesn't exist: report it as a possible takeover. Don't register anything.
- Dozens of alike names (customer1, customer2): one look at one of them. They are customers' data: check that the program allows it.

**Validate:** a name is an asset once it resolves and isn't the wildcard's address. **When it fails:** no answer from DNS isn't "gone".
**Done when** each odd name was resolved, or named in the report. **Next:** `recon-triage` in scope, `ports` outside of it.

Reading names by hand and "nobody else lists it" are Jason Haddix's; guessing series (4, 5) is osm's addition.
