---
name: recon-code
description: Use public code on GitHub to find hosts and domains no other source has, and files that leak. Use when recon has an odd domain, or the usual sources only repeat themselves.
---
# Public code

**Purpose.** Developers write down what the company forgot. **Before:** a confirmed domain or an odd one.
**Output:** names nobody else lists, repos worth reading. **Tools:** `recon_lookup github` (needs the user's GITHUB_TOKEN).

## Procedure
1. `github` with the domain. Then with the **oddest** domain or host you have: a rare name finds the few files that matter.
2. Prefer **personal** repos. The company's own were cleaned; a developer's copy of a work script was not.
3. A file that lists several of their names: `github` with that repo, which reads the file and brings all names in it.
4. For each name it brings, ask: does any other source know it? If not, it goes to the top: `dns`, also with `www.` in front.
5. New domain: `recon-ownership` before anything else.

## Decide
- Configuration, integration and deployment scripts rank above documentation, forks and lists of "top million sites".
- A list with everybody's domains says nothing about ownership.
- Path marked as a kind that holds secrets: give the user the repo and path. Don't fetch it, don't try a key, don't repeat one.
  They check whether the program wants leaked keys reported.

**Validate:** the host answers in DNS and isn't a wildcard. **When it fails:** without a token osm prints links the user can open; go on elsewhere.
**Done when** the main domain and each odd one were asked, and every new name was resolved.
**Next:** `recon-names`, `api-key-leaks`.

After Jason Haddix: an odd domain, a script on GitHub that listed it beside others, one of which no source knew, and behind it an
unpatched Jira nobody in IT had heard of.
