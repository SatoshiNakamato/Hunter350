---
name: recon-ownership
description: Decide whether a domain, network or host really belongs to the target. Use when recon finds an asset by a similar name, a shared certificate, a mail server or a bought company, before anything is done with it.
---
# Is it theirs?

**Purpose.** A wrong "yes" sends testing to a stranger. **Before:** the asset is in the map as "not clear whose". **Input:** its name.
**Output:** a verdict with proof, or an honest "unclear". **Tools:** `recon_map`, `recon_lookup`, `recon_note`.

## Procedure
1. `recon_map` about it: which source brought it, linked to what?
2. Ask for the strongest sign you can still get:

| Sign | Weight |
|---|---|
| same Microsoft tenant (`tenant` on both) | strong; osm confirms it by itself |
| same organisation in CAIDA (`related`) as a confirmed network | strong |
| network with their name, and their hosts are in it (`dns`) | strong |
| its mail or name servers are hosts of theirs (`dns`) | good |
| certificate that names their company as organisation (`certs` by name) | good: a CA checked it |
| redirects to them | medium: agencies and customers do that too |
| on one certificate with them | weak: hosters and agencies put customers on one |
| a file that lists it among their domains | medium: a reason to look, not proof |
| a similar name | weak: `acme.test` and `acme-shop.test` may be strangers |
| same cloud, CDN or hoster | nothing |

3. One strong sign, or two good ones that don't depend on each other: `recon_note` id, verdict yes, `proof` the exact text of an answer.
4. A sign against it: another company's tenant, holder or brand: verdict no, with that reason.

## Mind
- osm refuses a quote that doesn't name something already theirs. Then you have no proof yet: look further or leave it unclear.
- A tenant and a hoster both have customers. A company that hosts for others shows its customers' domains beside its own.
- What you remember about a purchase is a claim. Look for `certs` of the bought company's domain, then a sign from the table.
- Bought is not the same as in scope. Many programs leave acquisitions out: tell the user, don't test.

## When it fails
No tenant on either side says nothing. Then compare name servers, mail servers and the certificate's organisation.
**Done when** it is yes, no, or you name it as unclear with what you tried. **Next:** a yes opens its own leads by itself.

The tenant step follows Jason Haddix's use of CheckMDI; the weights are osm's.
