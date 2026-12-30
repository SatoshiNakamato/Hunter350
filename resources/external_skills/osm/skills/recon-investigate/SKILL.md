---
name: recon-investigate
description: Run a recon investigation of a company or domain from start to end. Use when asked for recon, an attack surface or what belongs to a target; it says which question to ask next and when to stop.
---
# Recon as an investigation

**Purpose.** Find the one asset nobody looks after. That is rarely on a list everybody has.
**Before.** A target is open (`recon_map` answers). **Input:** its map. **Output:** the map, and a report that says how you know.

## The round
1. **Look** at what the last answers changed (`recon_map` when unsure).
2. **Say** in a sentence what you now suppose and what is missing. A guess is a claim: `recon_note`.
3. **Choose** the lookup whose answer would change the picture most. The top lead is a proposal, not an order.
4. **Check** the answer: same thing from a second source? A wildcard? A stranger at the same hoster?
5. **Connect**: does this name, network or tenant turn up elsewhere? `recon_map` with `about` shows its links.

## What opens what
| You have | Ask | It can give |
|---|---|---|
| company name | `asn`, `certs` by organisation | own networks; domains, clouds included |
| AS number | `ranges`, `related` | address space; subsidiaries, bought companies |
| domain | `certs`, `subdomains`, `dns`, `tenant`, `github`, `archive` | hosts, mail network, same owner, private names, old addresses and scripts |
| mail server in a network that is no cloud | `asn` with that holder's name | the name they register networks under |
| a bought or former company | `certs` of its likely domain | old systems still running |
| an odd domain | `github` | files that list more of them |
| host in scope | `recon_probe` | what it is, more names in its certificate |
| an odd or old host in scope | `recon_ports` | services besides the web site |

## Decide
- No network by name: look at all DNS records before you conclude "all cloud". Mail often stays home when the site moves.
- One source only knows a host: look at it first. In all lists: others looked already.
- Many answers alike: stop there, change the kind of source.
- Automation is done when it only repeats itself. Then read: names, holders, files. What doesn't fit?

## When it fails
- Source failed: go on, try it again later. Never write "none" for it.
- Empty for the target's name: try a former name, a brand, the name in the certificate's organisation.
- Everything out of scope: finish passively and list what the user should add.

## Done when
Each confirmed domain had certs, subdomains and dns; each network ranges and related; nothing is "not clear whose" without a try;
the odd hosts were looked at or named. Then report: theirs and why, what stands out, what is unclear, what needs `/scope`.

Next: `recon-ownership`, `recon-names`, `recon-network`, `recon-code`, `recon-triage`.
Method after Jason Haddix, "Recon like an adversary"; the round and the table are osm's.
