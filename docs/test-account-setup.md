# Target-application test-account setup

Hunter350 researches only program folders supplied by the operator; these credentials belong to the
program's target application, not to any bounty platform.

## What is supported

- The worker can identify authorization-related research tasks and email a
  request for missing researcher-owned test credentials.
- It records only program handle, target origin, class names and secret *names*
  in `research.json`. It never writes credential values there.
- Manual A/B Bearer-token pairs can be bootstrapped through Northflank runtime secrets and are imported once into the encrypted persistent vault when the vault key is configured.
- The current authorization adapter accepts API Bearer tokens and uses them
  only with a program-scoped researcher-owned synthetic resource/template flow.
  It does not treat a password or browser cookie as a Bearer token.
- Two-account checks require distinct Account A and Account B credentials.
  A single owner token supports only the anonymous-versus-owner synthetic
  resource comparison; it cannot prove cross-account IDOR.

## Northflank worker secrets

For a manual program folder such as `example-program`, add these secrets to
the existing Hunter350 WORKER service:

- `H350_ACCT_EXAMPLE_PROGRAM_A_TOKEN`
- `H350_ACCT_EXAMPLE_PROGRAM_B_TOKEN`
- Optional: `H350_ACCT_EXAMPLE_PROGRAM_OWNER_TOKEN`

Use two different accounts that you own or are explicitly authorized to use.
Set the account values temporarily to API Bearer tokens issued by the target application.
With `HUNTER350_ACCOUNT_VAULT_KEY` configured and persistent `/data` mounted,
the next worker research cycle atomically imports the complete distinct pair into
`/data/account_vault.bin` and removes the token values from that process's
environment. The worker then reads the encrypted vault. Once the email/log
confirms vault readiness, remove the two bootstrap token variables from
Northflank; do not leave duplicate long-lived copies there. If the vault key is
missing/invalid, the pair is partial, or the vault already contains partial
account state, import fails closed. Never send tokens by email or chat.
Create a private synthetic object using Account B (or the owner account), store
a unique harmless marker in it, and set the resource ID and exact API template.
The two-account template must contain `{{resource_id_b}}`; the owner-only
template must contain `{{resource_id}}`. The endpoint must match a currently
discovered OpenAPI path and be in current eligible scope.

Do not put values in GitHub source, GitHub repository variables, email, logs,
or `/data/research.json`. Restart/redeploy the worker after adding bootstrap secrets. Keep the Fernet
vault key stable across deployments and never delete the persistent `/data`
volume; losing the key or volume makes the stored credentials unrecoverable.

At every worker start, Hunter350 prints a non-secret vault health line. It
reports whether the Fernet key is structurally valid, whether the persistent
volume is mounted, whether the vault file exists and decrypts, and whether its
permissions are restricted. A new vault is reported as READY_FOR_FIRST_IMPORT;
an existing vault is reported as READY. The log never prints the key or account
tokens.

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

## Registration adapter support (Hunter350 registration phase)

Hunter350 now has a registration-discovery and adapter layer:

- HTML form discovery identifies likely signup forms on the same HTTPS origin. It does not submit them.
- Browser reconnaissance records sanitized registration candidates and always reports zero form submissions.
- OpenAPI discovery identifies documented POST registration operations without invoking them.
- OAuth/OIDC discovery identifies an HTTPS issuer; it does not create accounts.
- The explicit REST JSON adapter can submit only a researcher-configured HTTPS endpoint after all policy, scope, consent, and per-program opt-in checks pass.

### Explicit REST adapter contract

The REST adapter is a library capability, not a universal auto-signup switch. A caller must provide a current scope-check callback and all of these conditions:

1. Current program automation policy is explicitly `AUTOMATION_ALLOWED`.
2. Program policy explicitly allows both registration and multiple accounts.
3. Researcher consent and multiple-account authorization are true.
4. Program-specific `H350_REG_<HANDLE>_ENABLED=true`.
5. Per-account `H350_REG_<HANDLE>_<A|B>_CONFIRMED=true`.
6. `H350_REG_<HANDLE>_<A|B>_FIELDS_JSON` is a JSON mapping of target field names to either account-specific `$ENV:H350_REG_...` secret references or `$GENERATE:PASSWORD` / `$GENERATE:USERNAME` for locally generated passwords and unique usernames. Every secret reference must belong to the exact program and account namespace. Account A and B must have confirmed, distinct email/username/phone identities.
7. The configured endpoint is HTTPS and confirmed in current eligible structured scope.

The adapter rejects redirects, never submits discovered HTML forms, and does not solve CAPTCHA, MFA, phone/email verification, or other human challenges. A verification-required response is returned as a handoff, not bypassed. Passwords and usernames can be generated locally with `$GENERATE:PASSWORD` and `$GENERATE:USERNAME`; email identities still require distinct configured inboxes if the target requires email; generated passwords are sent only in the signup request and are not persisted or logged.

### Autonomous REST provisioning configuration

The worker can invoke the explicit REST adapter when authorization research requires two accounts and every gate is satisfied. Configure these only on the existing Northflank WORKER service:

- `HUNTER350_ACCOUNT_VAULT_KEY`: a Fernet key generated once with `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`.
- `HUNTER350_ACCOUNT_VAULT_PATH`: optional; defaults to `/data/account_vault.bin`. Keep the Northflank `/data` volume mounted and persistent.
- `H350_REG_<HANDLE>_ENABLED=true`
- `H350_REG_<HANDLE>_CONSENT=true`
- `H350_REG_<HANDLE>_ENDPOINT`: the exact HTTPS registration endpoint, which must be in current eligible structured scope.
- `H350_REG_<HANDLE>_A_CONFIRMED=true` and `H350_REG_<HANDLE>_B_CONFIRMED=true`.
- `H350_REG_<HANDLE>_A_FIELDS_JSON` and `H350_REG_<HANDLE>_B_FIELDS_JSON`: field-name to secret-reference mappings.
- The referenced email/username and password values must be stored in program/account-specific `H350_REG_...` runtime secrets. Account A and B identity values must differ.

Example field-map values (replace the names with your application's actual API fields and use the exact program/account-specific secret names from the setup email):
- `{"email":"$ENV:H350_REG_<PROGRAM_HASH>_A_EMAIL","password":"$GENERATE:PASSWORD"}`
- `{"email":"$ENV:H350_REG_<PROGRAM_HASH>_B_EMAIL","password":"$GENERATE:PASSWORD"}`

The worker re-fetches current structured scope before each account registration. Submission-eligible VDP assets are included even when bounty eligibility is false. The program policy and asset instructions must explicitly allow account registration and multiple accounts. It writes a `PENDING` state to the encrypted vault before the POST and sends an idempotency key. If the request is interrupted, it will not retry automatically because the remote server may already have created the account. It requires manual reconciliation instead. Successful access tokens are encrypted at rest and passed directly to the live authorization validator; they are not copied into environment variables, logs, email, or `research.json`.

**Remaining application limits:** this is not universal signup across arbitrary applications. Only an explicitly configured REST JSON endpoint that returns an access token is currently eligible for automatic provisioning. HTML/browser forms, OAuth/OIDC, and OpenAPI paths are discovery-only. Applications that require browser login, cookie/session extraction, a separate login flow, email/phone verification, CAPTCHA, or MFA require a dedicated adapter and may require a human step. Hunter350 does not automatically create the private synthetic resource; the researcher must still configure its resource ID, harmless marker, and exact in-scope API template before IDOR validation can run.

### Concrete example: program handle `wickr`

The registration env namespace binds to the exact program handle (`WICKR_7941501A49`
for `wickr`). With every gate satisfied the worker creates both test accounts
itself — no manual account creation and no bootstrap tokens:

- `HUNTER350_ACCOUNT_VAULT_KEY`: Fernet key (keep stable across deployments).
- `H350_REG_WICKR_7941501A49_ENABLED=true`
- `H350_REG_WICKR_7941501A49_CONSENT=true`
- `H350_REG_WICKR_7941501A49_A_CONFIRMED=true`
- `H350_REG_WICKR_7941501A49_B_CONFIRMED=true`
- `H350_REG_WICKR_7941501A49_ENDPOINT=<exact HTTPS signup endpoint in current eligible scope>`
- `H350_REG_WICKR_7941501A49_A_FIELDS_JSON={"email":"$ENV:H350_REG_WICKR_7941501A49_A_EMAIL","password":"$GENERATE:PASSWORD"}`
- `H350_REG_WICKR_7941501A49_B_FIELDS_JSON={"email":"$ENV:H350_REG_WICKR_7941501A49_B_EMAIL","password":"$GENERATE:PASSWORD"}`
- `H350_REG_WICKR_7941501A49_A_EMAIL` / `H350_REG_WICKR_7941501A49_B_EMAIL`: two distinct inboxes you own.

On the next research cycle the worker registers both accounts at the configured
endpoint, encrypts the returned tokens into the vault, and — once the synthetic
resource names (`..._RESOURCE_ID`, `..._MARKER`, `..._TARGET_TEMPLATE`) are also
configured — closes the setup request so the notification emails stop.

### Why the signup-policy gate stays fail-closed

The signup-policy check is not an arbitrary tool restriction; it tracks the
target program's own rules and terms of service. Researcher consent
(`..._CONSENT=true`) covers the researcher's side and enables every automation
step the program permits, but it cannot grant permission on behalf of the
target. When the program's policy is silent or unclear about account
registration and multiple test accounts, the worker does not create accounts,
continues unauthenticated research, and emails one setup request per program at
most once per `HUNTER350_ACCOUNT_REQUEST_COOLDOWN_HOURS` (default 24, bounded
1–720; set it higher on the Northflank WORKER service to receive fewer
reminders). CAPTCHA, MFA, email/phone verification, rate limits and anti-abuse
controls are never bypassed regardless of configuration.
