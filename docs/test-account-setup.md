# Target-application test-account setup

Hunter350 hunts programs listed by HackerOne; these credentials belong to the
program's target application, not to HackerOne.

## What is supported

- The worker can identify authorization-related research tasks and email a
  request for missing researcher-owned test credentials.
- It records only program handle, target origin, class names and secret *names*
  in `research.json`. It never writes credential values there.
- Credentials are read from the Northflank worker's runtime environment.
- The current authorization adapter accepts API Bearer tokens and uses them
  only with a program-scoped researcher-owned synthetic resource/template flow.
  It does not treat a password or browser cookie as a Bearer token.
- Two-account checks require distinct Account A and Account B credentials.
  A single owner token supports only the anonymous-versus-owner synthetic
  resource comparison; it cannot prove cross-account IDOR.

## Northflank worker secrets

For a HackerOne program handle such as `example-program`, add these secrets to
the existing Hunter350 WORKER service:

- `H350_ACCT_EXAMPLE_PROGRAM_A_TOKEN`
- `H350_ACCT_EXAMPLE_PROGRAM_B_TOKEN`
- Optional: `H350_ACCT_EXAMPLE_PROGRAM_OWNER_TOKEN`

Use two different accounts that you own or are explicitly authorized to use.
Set the account values to API Bearer tokens issued by the target application.
Create a private synthetic object using Account B (or the owner account), store
a unique harmless marker in it, and set the resource ID and exact API template.
The two-account template must contain `{{resource_id_b}}`; the owner-only
template must contain `{{resource_id}}`. The endpoint must match a currently
discovered OpenAPI path and be in current eligible scope.

Do not put values in GitHub source, GitHub repository variables, email, logs,
or `/data/research.json`. Restart/redeploy the worker after changing secrets.

These program-specific variables are separate from the existing global
`H350_ACCOUNT_A_TOKEN`, `H350_ACCOUNT_B_TOKEN`, and `H350_OWNER_TOKEN`
used by the researcher-owned fixture workflow.

## Account creation

Hunter350 fails closed unless the program explicitly allows account
registration and multiple test accounts. Even then, automated signup requires
a compatible application-specific adapter; there is no safe universal signup
flow across arbitrary target applications. The worker will not bypass CAPTCHA,
MFA, email/phone verification, rate limits, anti-abuse controls, or program
terms. Where no compatible adapter exists, it asks the researcher to create
the account manually and add the runtime secret.

If multiple accounts are prohibited or unclear, do not create them. The bot
may continue unauthenticated research and use a single owner token only for
the narrow synthetic-resource comparison described above.
