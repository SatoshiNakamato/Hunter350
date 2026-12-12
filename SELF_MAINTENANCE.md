# Hunter350 self-maintenance

Hunter350 can propose small repository improvements with Gemini and open a pull request. It cannot merge its own changes.

## One-time setup

1. Create a Gemini API key in Google AI Studio: https://aistudio.google.com/app/apikey
2. In this repository, open Settings → Secrets and variables → Actions:
   https://github.com/SatoshiNakamato/Hunter350/settings/secrets/actions
3. Add one repository secret named `GEMINI_API_KEY`. Never put the key in a file, workflow YAML, issue, or chat.
4. Open Actions → Hunter350 Gemini self-maintenance and run the workflow once.

The configured model is `gemini-3.8-flash`. The Gemini Developer API currently lists free input/output usage for supported models subject to free-tier limits. Availability, quotas, and model access can change. Keep the Google AI Studio project on the free tier and do not link/enable paid billing for this project. If the free-tier quota is exhausted, the API call should fail and the workflow will stop without creating a PR. If you attach a billing account or upgrade the project, usage may become chargeable.

Google's free-tier terms say submitted content may be used to improve its products. This workflow sends only selected public Python source files, not the README, HackerOne API tokens, SMTP credentials, private validation plans, private evidence, contact details, or target-account data. Do not add secrets or private research artifacts to tracked source files.

## What the agent may do

- Inspect the public Python source context selected by the script.
- Create new top-level Python modules, add new test files, or update only the read-only status dashboard.
- Add new test files (it cannot edit existing tests).
- Run compilation and the complete unittest suite in a separate step that receives no model or GitHub credentials.
- Create a separate branch and open a pull request only after checks pass. The GitHub token is provided only to the final publishing step; checkout credential persistence is disabled.

## What the agent may not do

- Modify GitHub workflows, repository permissions, secrets, dependencies, or configuration.
- Modify scope enforcement, HackerOne API access, authorization validation, impact/report gates, findings, alerts, or correlation modules.
- Modify or delete existing tests.
- Run target scans, exploit tests, shell commands proposed by the model, or HackerOne submissions.
- Push to `main`, merge a pull request, or change branch protection.

Every proposed change requires human review and merge. The workflow has write permission only because it needs to push a proposal branch and open a pull request; the discovery and test workflows should remain read-only.

## Schedule

A weekly run is scheduled for Monday at 14:23 UTC. GitHub may delay scheduled workflows. You can also run it manually from the Actions tab.
