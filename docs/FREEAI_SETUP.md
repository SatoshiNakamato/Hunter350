# FreeAI.com setup guide

FreeAI.com is an optional, independent AI research provider for Hunter350. FreePI remains unchanged. When both keys are configured, Hunter350 runs each provider against the same sanitized endpoint inventory using separate persistent cursors and provider cooldown state. FreeAI receives a distinct research assignment and may receive FreePI's prior hypotheses only as explicitly unproven context, so it can look for different root causes.

## 1. Protect your API key

- Never commit an API key, paste it into an issue, or put it in a source file.
- If a key has been exposed, revoke it in FreeAI and create a replacement before deployment.
- Store the replacement as the Northflank secret `FREEAI_API_KEY`.
- Do not send the key in logs, screenshots, chat messages, or shell history that may be shared.

## 2. Verify the API from Termux

Use a placeholder in the command, not a real key:

```sh
read -rsp "FreeAI API key: " FREEAI_API_KEY
echo
curl --fail-with-body https://www.freeai.com/api/v1/chat/completions \
  -H "Authorization: Bearer $FREEAI_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "auto/coding:free",
    "messages": [{"role": "user", "content": "Reply with the word READY"}]
  }'
unset FREEAI_API_KEY
```

A successful response should contain `choices[0].message.content`. The returned `model` field is the model that actually answered. An `auto/...` alias may route to a different underlying model; do not assume the alias and returned model are identical.

## 3. Configure Northflank

In the `united-frame` worker service, add this secret:

| Variable | Value |
|---|---|
| `FREEAI_API_KEY` | Your newly rotated FreeAI.com API key |

Optional service variable:

| Variable | Default | Purpose |
|---|---|---|
| `HUNTER350_FREEAI_MODEL` | `auto/reasoning:free` | FreeAI model/alias used for research |
| `HUNTER350_FREEAI_MODEL_FALLBACK` | unset | Optional second model alias, only if listed by FreeAI's current model catalog |

The API base URL is fixed in the application to `https://www.freeai.com/api/v1`; do not set a separate base URL. Keep the existing `FREEPI_API_KEY` and `FREEPI_MODEL` unchanged. Do not add Gemini, Groq, or Lebrel settings.

## 4. What Hunter350 uses FreeAI for

FreeAI is an independent hypothesis generator. It is asked to look for overlooked business-logic flaws, multi-step state transitions, authorization inconsistencies, API edge cases, integration failures, and plausible vulnerability chains. It is not merely asked to repeat FreePI's findings.

- Both providers' hypotheses are combined and deduplicated before the existing validation workflow.
- Provider cursors are separate, so one provider's progress does not overwrite the other's.
- FreeAI's hypotheses are unproven leads, not evidence or proof of a vulnerability.
- Live program policy, scope, authorization, and asset checks remain authoritative immediately before any permitted validation.
- Model output cannot initiate network requests, create accounts, bypass protections, approve a finding, send a report, or submit reports to external platforms.
- Nuclei remains disabled unless separately enabled by the operator.

## 5. Privacy and data handling

FreeAI's free-model routing may send prompts to third-party model providers; provider data-use terms can differ. Hunter350 must not send API keys, passwords, cookies, account credentials, vault contents, or other secrets. Keep code-snippet sharing disabled unless you have reviewed and explicitly chosen otherwise. Treat target-derived metadata as potentially sensitive and send only the minimum sanitized inventory needed for analysis.

## 6. Verify after deployment

After Northflank deploys the branch containing the FreeAI integration, check the worker startup/provider status for:

- `freeai` listed as configured;
- FreePI still listed and operational;
- no API key value in logs;
- independent FreePI and FreeAI analysis cursors;
- provider cooldown/error status reported separately.

A configured key does not itself prove the provider is healthy. The provider smoke test should report a successful structured response. Do not treat synthetic fixture evidence as a live vulnerability. Hunter350 emails a PoC only after the existing live evidence gate passes; external report submission remains manual.

## API reference

- FreeAI.com API documentation: https://www.freeai.com/docs
- API endpoint: `POST https://www.freeai.com/api/v1/chat/completions`
- Model catalog: `GET https://www.freeai.com/api/v1/models`
