# Autonomous repository maintenance

Hunter350 runs a separate maintenance workflow weekly (Monday 04:17 UTC) and on manual workflow dispatch.

1. The proposal step uses the same configured AI provider selection and failover as the research worker. It does not require a separate Gemini key if another supported provider is already configured.
2. The model may create approved Python modules, new tests, Markdown documentation and public learning-source JSON. It may update only approved non-protected package modules.
3. The proposal is compiled and the full unit-test suite is run before publication. Generated tests execute without provider credentials or GitHub tokens.
4. The workflow opens a pull request from a dedicated bot branch. It never merges the PR or submits HackerOne reports.

## File deletion policy

There is no delete operation. The proposal validator rejects delete actions, path traversal, unexpected working-tree changes, Git diff deletions, renames, copies and file-type changes. Protected scope, evidence, proof, orchestration and maintenance modules cannot be edited by the autonomous maintainer.

The GitHub checkout uses `persist-credentials: false`. Provider secrets are available only to the proposal step; the GitHub token is provided only to the final publication step after tests pass.

## Required GitHub Actions configuration

At least one supported provider secret must be configured in repository Actions secrets: `LEBREL_API_KEY`, `GEMINI_API_KEY` or `GROQ_API_KEY`. Optional repository variables can select `HUNTER350_AI_PROVIDER` and model names. If no provider is configured or its quota is exhausted, the workflow stops without changing files.

The GitHub Actions token needs `contents: write` and `pull-requests: write` so it can push a bot branch and open a PR. It is not available to proposal generation or tests.
