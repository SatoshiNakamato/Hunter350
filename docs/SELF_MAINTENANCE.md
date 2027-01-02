# Autonomous repository maintenance

Hunter350 runs a separate maintenance workflow on manual workflow dispatch
only. At `ec30bcffbccfb51f58fcd35eef63f36a0b62d655`,
`autonomous-engineering.yml` has no schedule trigger; earlier weekly/daily
cadence notes were stale.

1. The proposal step uses the same configured AI provider selection and failover as the research worker. It uses FreePI; no retired provider keys are needed.
2. The model may create approved Python modules, new tests, Markdown documentation and public learning-source JSON. It may update only approved non-protected package modules.
3. The proposal is compiled and the full unit-test suite is run before independent review and patch export. Generated tests execute without provider credentials or GitHub tokens.
4. After review, if changes were produced, the workflow exports the reviewed proposal as a binary Git patch artifact (`hunter350-reviewed-proposal-<run_id>`, retained for 7 days) for maintainer-controlled integration. It does not push a branch or open a pull request, merge changes, deploy, or submit external reports.

## Problem-register dispatch restriction

While a critical blocker (currently PRB-001) is present in
`docs/roadmap.md`, blank-task self-selection is rejected by
`engineering_agent._task()` before provider proposal. A dispatched task
must name a problem-register entry or other operator-directed independent
safe work. The workflow input remains optional, but blank input no longer
falls back to highest-impact self-selection while a critical blocker is
open; with no critical blocker, it selects the highest-priority register
entry not already covered by an open PR.

The bot may append evidence and propose register updates. Propose-time
validation rejects `docs/roadmap.md` changes to closure states
(`CODE-COMPLETE`, `DEPLOYED-VERIFIED`, `OPERATIONALLY-CLOSED`), blocker
classifications, or field-verification dispositions; those transitions
remain operator-only. Independent review and maintainer-controlled
integration remain required.

## File deletion policy

There is no delete operation. The proposal validator rejects delete actions, path traversal, unexpected working-tree changes, Git diff deletions, renames, copies and file-type changes. Protected scope, evidence, proof, orchestration and maintenance modules cannot be edited by the autonomous maintainer.

The GitHub checkout uses `persist-credentials: false`, and the workflow declares read-only `contents: read` and `pull-requests: read` permissions. The GitHub token is used only by the open-PR overlap collection step; provider secrets are available only to the proposal and independent-review steps, and generated tests omit provider credentials and GitHub tokens. There is no publication step.

## Required GitHub Actions configuration

The `FREEPI_API_KEY` secret must be configured in repository Actions secrets (free key from freepi.ai/dashboard/api). Optional repository variables can select model names: `FREEPI_MODEL` (worker), `HUNTER350_ENGINEERING_MODEL` (brain), and `HUNTER350_AI_MODEL_FALLBACK`. If FreePI is not configured or the free lane is unavailable, the workflow stops without changing files.

No write permission is required for maintainer-controlled integration because the workflow exports a patch artifact rather than pushing a branch or opening a PR.
