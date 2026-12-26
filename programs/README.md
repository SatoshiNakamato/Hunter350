# Manual program library

Add one folder per program. The worker reads only this folder; it does not
connect to HackerOne or any other bounty platform.

Copy the program's current policy/guidelines verbatim into `policy.md`.
List only explicitly authorized assets in `scope.json`. Use one folder per
program, named with lowercase letters, digits, hyphens, or underscores.

Before enabling a program, verify the supplied policy permits the intended
activity. The worker fails closed when policy/scope files are missing,
malformed, empty, or contain ambiguous asset entries. A folder entry is not
proof of authorization: keep the source URL and date in program.json.

See `template/` for the required file layout. Do not place credentials,
cookies, API tokens, or private user data in this directory.
