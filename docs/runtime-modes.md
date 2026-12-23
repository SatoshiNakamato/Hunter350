# Hunter350 runtime modes

`HUNTER350_HEAVY_RECON_ENABLED` controls resource-intensive reconnaissance as a unit.

- **512 MB / 0.2 vCPU worker:** set it to `false`. The worker continues program discovery, policy/scope evaluation, lightweight research orchestration, evidence validation, durable research-state persistence, chain assessment and report delivery. Chromium, the Go reconnaissance tools and terminal recon are skipped with an explicit `HEAVY_RECON_DISABLED` status.
- **Dedicated heavy-recon worker (recommended >= 2 GB):** set it to `true` and provision the browser and pinned Go tool binaries. Program scope, published policy, authorization checks, DNS safety and rate limits remain mandatory in either mode.

`HUNTER350_NUCLEI_ENABLED` remains a separate opt-in and does not override the heavy-recon toggle. Disabling heavy reconnaissance must never mark deferred discovery or validation as completed.
