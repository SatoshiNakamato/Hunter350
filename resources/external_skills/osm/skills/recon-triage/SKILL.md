---
name: recon-triage
description: Choose which live hosts to attack first and what to ask of an application. Use when recon has many live sites in scope, or to plan the test of one application after recon.
---
# What to look at first

**Purpose.** Spend the hours where others didn't. **Before:** hosts that resolve, in the scope. **Input:** the map.
**Output:** a ranked short list with a reason each, and where to start in each. **Tools:** `recon_probe`, `recon_ports`, `http_request`, `crawl`.

## Sort
`recon_probe` them all, then:
- **Up:** product panels, old-looking pages, logins of custom applications, folder listings, errors, APIs, configuration and comparison
  tools, anything for developers, anything only one source knew.
- **Down:** the main site and shop, identity providers (Okta, Microsoft), default pages, the same page again.
- A product with a version: known holes first (`cve-exploits`). Its documented default password: tell the user, don't try it.

## Seven questions for one application
1. How does it pass data: `?id=1` or `/orders/1`? That is where you test.
2. How and where does it name users: number, email, UUID? Each place outside the session is one for `idor`.
3. Are there roles or tenants? Test up, across, and without a login.
4. What is the one thing worth stealing **here**? A stream key, an invoice, a licence.
5. Did it have bugs before? Look for weak fixes and their return.
6. What does its framework protect, and what was bolted on beside it: editors, webhooks, importers?
7. Where do uploads and data end up?

## Heat map
Uploads; content types (XML: `xxe`; multipart; JSON: is there an API for more?); API methods the page doesn't use; stored fields of the
account section; integrations and webhooks (`ssrf`); errors; paths and headers as input; **new** features; **paid** features; admin functions.

**Validate:** open the page before you rank it: a title can lie. **When it fails:** no answer from here can be a firewall; say so.
**Done when** each live host in scope has a kind and the best five have a reason and a first question.
**Next:** the playbook of the kind of bug the answer points at.

Questions and heat map: Jason Haddix, "Recon like an adversary". osm sorts by page text; the screenshots `recon_probe` saves are for the user's own eyes.
