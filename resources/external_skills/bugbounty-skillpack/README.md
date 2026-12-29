# skillpack — Open-Source Bug Bounty Skill Pack

A curated set of **14 agentic skills** for bug-bounty hunting, web/LLM security auditing,
and validated report writing. Each skill is a `SKILL.md` (plus optional `references/`)
following the agent-skills format used by Hermes Agent and Claude Code.

**Authorized testing only.** Use these skills solely against targets you are explicitly
authorized to test (bug-bounty program scope, your own systems, or local labs).
See [RULES.md](RULES.md) for the operating guardrails.

## What's inside

| Skill | Use when |
|---|---|
| `bb-methodology` | Session start / lost on a target — full hunting workflow + mindset |
| `web2-recon` | Starting recon on any web target — full pipeline |
| `web2-vuln-classes` | Hunting a specific web2 vuln class (IDOR, SSRF, smuggling, 26 classes) |
| `bug-chaining` | A low/medium finding could chain to Critical |
| `triage-validation` | Before writing any bug report — validation gates |
| `report-writing` | Writing a validated security bug report |
| `argus` | Scanning for CORS, CRLF, NoSQLi, JWT, blind bugs (OOB confirmation) |
| `jsmax` | Extracting secrets and impact from JS files |
| `llm-redteam` | Red-teaming an LLM chat or agent endpoint |
| `mcp-server-audit` | Auditing MCP servers or agent tool configs |
| `agentic-app-audit` | Black-box auditing a deployed AI agent |
| `graphql-audit` | Auditing a GraphQL endpoint for security bugs |
| `cicd-security` | Hunting CI/CD pipeline security bugs |
| `security-arsenal` | XSS/SSRF/SQLi/XXE/SSTI payloads or WAF bypasses |

Plus `RULES.md` — general rules of engagement (payment guard, KYC guard, submission hold,
verification-before-claim, autonomous-mode rotation, authorized-testing-only).

## Install

### Hermes Agent
Copy the skill directories into your profile's skills directory:

```bash
./install.sh --hermes           # copies skills/*/ to ~/.hermes/skills/
```

Or install selectively via the `skill_manage` tool / skill UI.

### Claude Code
```bash
./install.sh --claude           # copies skills/*/ to ~/.claude/skills/
```

### Both
```bash
./install.sh --hermes --claude
```

After installing, restart the agent session (or reload skills) so the new skills are
picked up. Each skill directory is self-contained — delete one to remove it.

## Repository layout
```
skills/<name>/SKILL.md            # skill definition (frontmatter + content)
skills/<name>/references/*.md    # supporting deep-dive references
RULES.md                          # rules of engagement
LICENSE                           # MIT
install.sh                        # installer (--hermes | --claude)
```

## Licensing & attribution
This repository is MIT-licensed (see LICENSE). The skills are derived from open-source
skill sets with their own attribution footers preserved in each `SKILL.md`
(`awarexone/Agentic-Bug-Hunter` — MIT; `trailofbits/skills` — CC-BY-SA-4.0 for
`report-writing`). Respect those licenses when redistributing.

## Disclaimer
These skills include real exploit payloads and testing recipes. They exist for
**authorized security testing and defense**. Unauthorized use against systems you do not
own or lack explicit permission to test is illegal. The authors accept no liability for
misuse.
