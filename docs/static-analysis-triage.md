# Static-analysis triage

## Ruff

The complete broader command used for triage is:

```sh
ruff check hunter350 fixture_service tests
```

After addressing the findings at baseline `bece3b53e8197e4b006a1429827cb694c04890f3`, the broader Ruff run reports **0 findings**. This includes the 74 test-only nested context-manager warnings, the string-joining suggestions, the redundant encoding arguments, the provider/manifest type-validation warnings, the request-scope conditional, and temporary-file lifecycle warnings. No Ruff rules were disabled or suppressed. The 74 context-manager changes preserve nesting order while using one `with` statement; the upstream tool temp files now use an `ExitStack` whose lifetime extends through process completion and whose `finally` path reaps the process before context exit closes the files.

The repository's configured CI selection remains unchanged.

## Default Bandit low-severity triage

The configured CI command (`bandit -r hunter350 fixture_service -ll`) reports no issues. Default Bandit still reports 17 low-severity findings; these are not suppressed, and the call-site controls and reasons are recorded below. The six B404 entries are imports for required process execution. The eight B603 entries use bounded argv execution without shell interpretation, constrained arguments, timeout/output limits, and process-group cleanup. Three B105 entries are a boolean `False` result field or the `$GENERATE:PASSWORD` registration sentinel; none contains a credential. The complete test suite plus configured static/security gates exercise these boundaries.

| File:line | Rule | Specific triage |
|---|---|---|
| `hunter350/autonomous_validation.py:1197` | B105 | `False` is a boolean recording that no password-reset side effect occurred; it is not password data. |
| `hunter350/browser.py:15` | B404 | Import required to launch and supervise the isolated browser process. |
| `hunter350/browser.py:566` | B603 | Child is launched with an argv list, no shell, bounded environment and lifecycle timeout/cleanup. |
| `hunter350/engineering_agent.py:13` | B404 | Import required to invoke the controlled local validation/test commands. |
| `hunter350/engineering_agent.py:52` | B603 | The command is an argv list executed without a shell in a constrained environment, with a timeout. |
| `hunter350/nuclei_runner.py:14` | B404 | Import required to manage the pinned scanner process. |
| `hunter350/nuclei_runner.py:262` | B603 | Fixed scanner argv with validated template directory, timeout and bounded process environment. |
| `hunter350/nuclei_runner.py:1163` | B603 | Validated scanner argv, bounded template inputs, timeout and controlled environment. |
| `hunter350/nuclei_runner.py:1616` | B603 | Scanner launched using a validated argv list with bounded output handling and cleanup. |
| `hunter350/registration.py:272` | B105 | `$GENERATE:PASSWORD` is a sentinel directing the adapter to generate a new password; it is not a literal password. |
| `hunter350/registration.py:663` | B105 | Same generated-password sentinel used for researcher-authorized registration field mapping; no credential is embedded. |
| `hunter350/self_maintenance.py:14` | B404 | Import required for explicitly bounded local repository maintenance commands. |
| `hunter350/self_maintenance.py:224` | B603 | Fixed/validated argv, shell disabled, controlled environment and bounded execution. |
| `hunter350/terminal.py:12` | B404 | Import required for the restricted local command adapter. |
| `hunter350/terminal.py:26` | B603 | Allowlisted argv, `shell=False`, minimal environment, closed stdin, output cap and timeout. |
| `hunter350/upstream_tools.py:14` | B404 | Import required to execute pinned recon tools with scope checks. |
| `hunter350/upstream_tools.py:111` | B603 | Tool is launched by argv without a shell; scope rechecks, minimal environment, output cap, timeout and process-group termination apply. |

## Deployment-verification boundary

No result here establishes Northflank deployment behavior. The production image build/isolated worker-cycle test and offline memory-limited tests are controlled CI/container checks only. Actual Northflank cgroup telemetry, `/data` volume permissions and persistence, restart recovery, worker-lock behavior under platform restarts, and provider connectivity remain deployment checks; no real Northflank access was available in this audit session.
