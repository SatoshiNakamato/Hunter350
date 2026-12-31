# Northflank production verification — release provenance and worker health

This is an operator-executed verification plan. It does not assert that a deployment exists or passed. The source SHA must be read from the selected build's immutable provenance; do not pin this procedure to an older SHA when `main` advances. No credentials belong in the terminal transcript or in the evidence returned to the engineering team.

## Build and runtime provenance fields

The production Dockerfile accepts `HUNTER350_BUILD_REPOSITORY`, `HUNTER350_BUILD_BRANCH`, `HUNTER350_BUILD_REVISION` (full 40-character commit), and `HUNTER350_BUILD_ID` as Docker build arguments. The GitHub production-image CI build supplies these from the actual checkout and run. Configure the Northflank service's image build to pass the corresponding values from that build's own source/build metadata; do not copy a SHA or build ID from an earlier deployment. If the Northflank build configuration cannot pass them, the image will show `unknown` and provenance is incomplete; do not mark it verified.

At startup, the worker emits one JSON `worker_startup_identity` event. `build_*` values came from a read-only image metadata file written from build arguments and corroborating OCI labels; `deployment_*` values came from runtime platform metadata. `status=MISMATCH` means revision sources conflict; `status=INCOMPLETE` means required identity fields were unavailable; only `status=VERIFIED` with a full revision and matching platform commit prefix is acceptable. The output includes module fingerprint and Python runtime version. `image_digest` is `unavailable` unless the platform supplies a valid immutable `sha256:<64 hex>` digest at runtime. A final image's digest is computed after image creation and is not embedded as its own build-time label; confirm it in Northflank's build/deployment artifact details and correlate it with the deployment ID. Never infer the digest from a tag.

## Safety and evidence rules

- Verify the current Northflank deployment is the image built from the exact full source commit authorized for that release. A branch name, mutable tag, or matching version string alone is insufficient.
- Do not change authorization variables, program scope, hCaptcha behavior, provider keys, or target settings for this exercise. Do not add programs, create accounts, submit reports, or manually launch a target scan.
- Observe a normal worker cycle against the already configured, explicitly authorized program set. The only manual worker command below is a duplicate-lock probe with a no-op hunt callback; it cannot run research work.
- Never paste environment-variable values, secret-manager screens, request headers, tokens, account data, target URLs, raw research JSON, or full application state into the evidence. The commands below emit only bounded counters and file metadata.
- Stop if the exact SHA, 512 MiB limit, mounted writable `/data`, or expected worker UID cannot be confirmed. Do not call an indeterminate result a pass.

## Northflank UI navigation and image identity

1. Open the Northflank console and select the **workspace** that owns Hunter350.
2. Open **Projects** → the Hunter350 project → **Services** → the continuous Hunter350 worker service. Do not use a one-off job, preview service, or the fixture service.
3. Open the service's **Builds** (or **Builds & Deployments**) view. Select the build/deployment intended for production and open its build details.
4. Confirm the source repository is `SatoshiNakamato/Hunter350`, source ref is the intended release branch, and the full 40-character source commit matches the approved release record for this deployment. Do not use an old runbook SHA as the expected release revision. Record the build ID, deployment ID, image digest (not just a mutable tag), and full source commit shown by Northflank. Compare these against the `worker_startup_identity` JSON event. The build-time revision and deployment-supplied revision must agree (a short platform commit may prefix-match the full build SHA); `status` must be `VERIFIED`. `MISMATCH`, `INCOMPLETE`, a short-only runtime identity, or unavailable build details means image identity is **unverified**.
5. In **Runtime/Resources** (sometimes shown under service configuration), confirm the service memory limit is **512 MiB** (536,870,912 bytes), with no larger sidecar/container limit being substituted for the worker limit. Record CPU and replica count too. Use exactly one worker replica for this check.
6. In **Volumes/Storage**, confirm a persistent writable volume is attached at `/data` to this service. Record the volume identity and mount path, but do not share storage credentials. A container writable layer is not an acceptable substitute.
7. If the service exposes environment configuration, inspect it by variable *name/presence only*. Do not screenshot or copy values. The image defaults relevant here are `HUNTER350_RESEARCH_STATE=/data/research.json`, `HUNTER350_STATE_SYNC_REQUIRED=true`, `HUNTER350_STATE_REPOSITORY`, `HUNTER350_STATE_GITHUB_TOKEN`, `HUNTER350_STATE_ENCRYPTION_KEY`, and active provider `FREEPI_API_KEY` (optional model override `FREEPI_MODEL`). The three state-sync settings must be configured together when required; never disclose their values. Legacy provider keys are not used by the active provider selector. Confirm configuration only inside the secured console against the service's approved settings; do not change anything for this check.
8. Deploy/redeploy only if your normal release procedure authorizes it. Select the immutable build identified in step 4, use the deployment action actually available for the service, and wait for the replica to become healthy. Record deployment start/ready timestamps and final image digest. If the release process does not allow redeployment, check the currently deployed replica and report deployment as not performed.

Repository review confirms the Docker image sets `/data/research.json`, requires encrypted state sync, runs the worker as UID/GID 10001 after entrypoint ownership setup, and uses FreePI. The repository contains no Northflank service manifest or account-specific service configuration, so UI labels, actual configured variables, image provenance, volume attachment, and deployed resource values cannot be verified from source. Northflank labels vary; navigate using the service's build/deployment details, resource settings, volume attachments, logs, metrics, and any attached-container console actually available in your account. Do not assume a control exists. If provenance or a required control cannot be located, report it as unavailable/unverified rather than inferring it.

## Startup and health baseline

In the service's **Logs** view, select the newly started replica and capture the following bounded startup lines (redact any unrelated target/program information):

- `worker_startup_identity` JSON — build-time `build_*`, deployment-supplied `deployment_*`, status, selected revision, image digest availability, source module fingerprint and Python version;
- `worker_scheduler_ready` JSON — `single_instance_lock=HELD`, `research_concurrency=1`, boot ID and deployment revision;
- `research_cycle_started`, `program_research_started`, `program_research_finished`, and `research_cycle_summary` JSON events — correlate on deployment revision, boot ID, cycle ID, and program handle;
- `transport_failure` JSON — `error_class` (`dns`, `tls`, `timeout`, `connection`, `redirect`, `http_response`, or `destination_validation`), safe OS diagnostic/errno, and the same correlation fields; no target URL, request path, headers, or secret is logged;
- `Worker cgroup memory diagnostic` — current, peak, limit and `memory_events`;
- `Startup memory stage [...]` rows — startup cgroup deltas and errors;
- `Research storage` — writable and `/data mount active=True`;
- `research_cycle_finished`/`research_cycle_summary` — `SUCCEEDED`, `FAILED`, or `DEFERRED`, nonzero failure status, and per-program outcomes keyed by handle;
- any `Worker lock unavailable`, `Worker heartbeat write failed`, `Research memory unavailable`, `Research storage ... ready=False`, or browser/resource guard failure.

Transport failures now emit one sanitized `transport_failure` JSON event with category and safe OS error detail; correlate by `deployment_revision`, `boot_id`, `cycle_id`, and `program_handle`. Persistent incomplete cycles remain incomplete, schedule a capped exponential program retry (1, 2, 4, 8, then 15 minutes), and are not marked terminally complete. During a program retry hold, the worker emits `DEFERRED` and rechecks no more often than every five minutes; a failed cycle is not logged as success.

From **Terminal/Console** attached to the *running replica* (not a new standalone container), run the liveness probe:

```sh
python -m hunter350 --health
```

Expected: JSON `status` is `HEALTHY`, `heartbeat_fresh` is true, `persistent_storage_ready` is true and `storage_mount_active` is true. A healthy result is a liveness/storage check only; it does not prove provider connectivity, research completion, or target authorization.

If the console opens as root (`id -u` prints `0`), prefix each `python ...` command below with `gosu 10001:10001` (for heredoc blocks, write `gosu 10001:10001 python - <<'PY'`); this matches the entrypoint's worker UID. If it already opens as UID 10001, run the commands directly. Do not run them as root and then infer that the worker UID has write access.

## `/data` ownership, integrity, and restart persistence

Run this **before restarting**. The fixed probe name is deliberately outside application state and contains no secret. It must not already exist; if it does, stop and use a new unique suffix in both commands below.

```sh
# Root console: invoke the heredoc as `gosu 10001:10001 python -`
python - <<'PY'
import hashlib, json, os, stat
from pathlib import Path

root = Path('/data')
probe = root / '.northflank-verify-1515315'
payload = b'Hunter350 Northflank volume persistence probe for 1515315d7975d8ffaf9728a884e22704c3eb9cf5\n'
if not root.is_mount():
    raise SystemExit('DATA_VERIFY=FAIL reason=not_a_mount')
if os.geteuid() != 10001:
    raise SystemExit(f'DATA_VERIFY=FAIL reason=wrong_uid uid={os.geteuid()}')
if not os.access(root, os.W_OK | os.X_OK):
    raise SystemExit('DATA_VERIFY=FAIL reason=worker_uid_cannot_write_mount')
if probe.is_symlink() or probe.exists():
    raise SystemExit('DATA_VERIFY=FAIL reason=probe_already_exists_or_is_symlink')
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
fd = os.open(probe, flags, 0o600)
try:
    with os.fdopen(fd, 'wb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    dirfd = os.open(root, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)
except BaseException:
    try:
        os.unlink(probe)
    except OSError:
        pass
    raise
actual = probe.read_bytes()
st = probe.stat(follow_symlinks=False)
result = {
    'data_verify': 'PASS' if actual == payload else 'FAIL',
    'mount_active': root.is_mount(),
    'worker_uid': os.geteuid(),
    'mount_uid': root.stat().st_uid,
    'mount_mode': oct(stat.S_IMODE(root.stat().st_mode)),
    'probe_uid': st.st_uid,
    'probe_mode': oct(stat.S_IMODE(st.st_mode)),
    'probe_bytes': st.st_size,
    'probe_sha256': hashlib.sha256(actual).hexdigest(),
}
print(json.dumps(result, sort_keys=True))
if result['data_verify'] != 'PASS' or st.st_uid != 10001 or stat.S_IMODE(st.st_mode) != 0o600:
    raise SystemExit(1)
PY
```

Expected: `data_verify=PASS`, mount active, worker UID and probe owner `10001`, probe mode `0o600`, and successful fsync/readback. Record the printed probe SHA-256.

Before restart, capture research-state **metadata only** with the following read-only command. It prints no program names, finding data, tokens, or file contents:

```sh
# Root console: invoke the heredoc as `gosu 10001:10001 python -`
python - <<'PY'
import hashlib, json, os, stat
from pathlib import Path

p = Path(os.getenv('HUNTER350_RESEARCH_STATE', '/data/research.json'))
root = Path('/data').resolve(strict=True)
try:
    resolved = p.resolve(strict=True)
except OSError:
    raise SystemExit('STATE_VERIFY=FAIL reason=state_missing_or_unresolvable')
if root not in resolved.parents or p.is_symlink() or not resolved.is_file():
    raise SystemExit('STATE_VERIFY=FAIL reason=state_unsafe_or_outside_data')
if resolved.stat().st_size > 8 * 1024 * 1024:
    raise SystemExit('STATE_VERIFY=FAIL reason=state_exceeds_application_limit')
p = resolved
raw = p.read_bytes()
state = json.loads(raw)
valid = (
    isinstance(state, dict)
    and state.get('schema_version') == 1
    and isinstance(state.get('programs'), dict)
    and isinstance(state.get('checkpoints'), dict)
    and isinstance(state.get('runs'), list)
)
st = p.stat(follow_symlinks=False)
print(json.dumps({
    'state_verify': 'PASS' if valid else 'FAIL',
    'file': p.name,
    'bytes': len(raw),
    'sha256': hashlib.sha256(raw).hexdigest(),
    'uid': st.st_uid,
    'mode': oct(stat.S_IMODE(st.st_mode)),
    'program_count': len(state.get('programs', {})) if isinstance(state, dict) else -1,
    'checkpoint_count': len(state.get('checkpoints', {})) if isinstance(state, dict) else -1,
    'checkpoint_event_count': len(state.get('checkpoint_events', [])) if isinstance(state, dict) else -1,
    'run_count': len(state.get('runs', [])) if isinstance(state, dict) else -1,
    'backup_present': p.with_suffix(p.suffix + '.bak').is_file(),
}, sort_keys=True))
if not valid:
    raise SystemExit(1)
PY
```

Record the output. It intentionally excludes state values. If the primary file does not exist, is malformed, or is outside `/data`, stop and preserve both primary and backup files; do not repair or overwrite them during this exercise.

## 512 MiB memory, OOM counters, and normal workload

Use the service **Metrics** view to record memory utilization for the selected replica. Also run this cgroup sampler in the attached terminal. It uses the application's read-only cgroup reader, emits only counters, and samples for 15 minutes. Start it while the service is otherwise quiet, then let the normal worker continue its configured authorized cycle(s); do not manually launch scans or add targets. If a normal cycle lasts longer than 15 minutes, run it again over the active portion of that cycle.

```sh
# Root console: invoke the heredoc as `gosu 10001:10001 python -`
python - <<'PY'
import json, time
from hunter350.resource_guard import memory_snapshot

def take():
    s = memory_snapshot()
    return {k: s.get(k) for k in (
        'current_mb', 'memory_peak_mb', 'limit_mb', 'available_mb',
        'effective_current_mb', 'file_cache_mb', 'memory_stat_mb',
        'memory_events', 'memory_pressure',
    )}

before = take()
observed_max = before.get('current_mb')
samples = 0
started = time.monotonic()
print(json.dumps({'sample': 'START', **before}, sort_keys=True), flush=True)
try:
    while time.monotonic() - started < 900:
        time.sleep(5)
        row = take()
        current = row.get('current_mb')
        if isinstance(current, int):
            observed_max = max(observed_max or current, current)
        samples += 1
        if samples % 12 == 0:
            print(json.dumps({'sample': samples, **row}, sort_keys=True), flush=True)
finally:
    after = take()
    start_events = before.get('memory_events') or {}
    end_events = after.get('memory_events') or {}
    deltas = {k: end_events.get(k, 0) - start_events.get(k, 0)
              for k in ('high', 'max', 'oom', 'oom_kill', 'oom_group_kill')}
    print(json.dumps({
        'sample': 'SUMMARY', 'samples': samples,
        'observed_interval_max_mb': observed_max,
        'start': before, 'end': after, 'event_deltas': deltas,
    }, sort_keys=True), flush=True)
PY
```

Expected: `limit_mb` is `512` (or the byte limit in cgroup is exactly 536,870,912); `current_mb` and interval/cgroup peaks remain below the limit; `oom`, `oom_kill`, and `oom_group_kill` deltas are zero. `memory.events`/PSI being unavailable is **not** a zero; record it as unavailable and treat those metrics as unverified. Prefer visible headroom rather than a peak pinned at 512 MiB. Worker logs also emit periodic cgroup current/peak/limit, `memory_events`, `memory_stat_mb`, and process RSS. Compare them with Northflank's per-replica Metrics graph. A worker restart, OOM event, `Resource temporarily unavailable`, or repeated `RESOURCE_GUARD_DEFERRED`/browser failure is a failure signal requiring investigation.

For a valid representative load, leave normal service scheduling and current operator-approved program configuration unchanged. Record at least one ordinary cycle start and completion from logs. Do not provoke memory pressure, change target scope, or trigger a new live scan just to create load.

## Single-instance lock and recovery across restart

From **Terminal/Console attached to the same running replica**, run the no-op duplicate probe below as UID 10001. This deliberately supplies a no-op `hunt_fn`: even if the lock were broken, this command cannot run a research cycle or contact a target.

```sh
# Root console: invoke the heredoc as `gosu 10001:10001 python -`
python -c 'from hunter350.worker import run_worker; raise SystemExit(run_worker(max_cycles=1, hunt_fn=lambda: 0))'
```

Expected: the command exits with code `1` and logs exactly the duplicate-worker refusal (`Worker lock is already held; refusing to start a concurrent worker instance.`). This is an expected result for the probe, not an application deployment failure. A cycle starting, exit code `0`, or missing lock refusal means duplicate prevention failed; stop and do not run any real duplicate worker.

Now use the service's **Deployments** view → current deployment → **Restart** (restart the running service; do not delete/recreate the volume). Wait for the replacement replica. Confirm a fresh runtime identity/startup, `single_instance_lock=HELD`, a fresh heartbeat, `Research storage ... writable=True ... /data mount active=True`, and a normal cycle start. Run `--health` again; it should report `HEALTHY`. Repeat the no-op duplicate probe: it must again exit `1` with the refusal. This proves the old process released its flock and the restarted process acquired it; do not infer lock recovery merely from a persistent `worker.lock` file.

## Restart persistence and state recovery

After the service is back, run the **read-only research-state metadata command** above again. Expected: the primary state still parses as schema version 1, remains under `/data`, the checkpoint/run ledgers are valid, and the application reaches a normal cycle without a research-memory recovery failure. Counts may increase during ordinary worker operation; compare them with the pre-restart counts and explain any decrease. If the pre-restart state was non-empty, it must not silently reset to an empty new state. Record the post-restart hash and counts, but do not paste state contents.

Then run the probe verification below with the **same worker UID**. It must read the exact pre-restart bytes and match the recorded hash. This proves `/data` survived the service restart independently of the worker's changing ledger.

```sh
# Root console: invoke the heredoc as `gosu 10001:10001 python -`
python - <<'PY'
import hashlib, json, os, stat
from pathlib import Path

root = Path('/data')
probe = root / '.northflank-verify-1515315'
expected = b'Hunter350 Northflank volume persistence probe for 1515315d7975d8ffaf9728a884e22704c3eb9cf5\n'
if not root.is_mount() or os.geteuid() != 10001 or not probe.is_file() or probe.is_symlink():
    raise SystemExit('DATA_RESTART_VERIFY=FAIL reason=mount_uid_or_probe_invalid')
actual = probe.read_bytes()
st = probe.stat(follow_symlinks=False)
sha = hashlib.sha256(actual).hexdigest()
print(json.dumps({
    'data_restart_verify': 'PASS' if actual == expected else 'FAIL',
    'sha256': sha,
    'uid': st.st_uid,
    'mode': oct(stat.S_IMODE(st.st_mode)),
    'bytes': st.st_size,
}, sort_keys=True))
if actual != expected or st.st_uid != 10001 or stat.S_IMODE(st.st_mode) != 0o600:
    raise SystemExit(1)
PY
```

After recording a pass, remove only this known verification file and fsync `/data`:

```sh
# Root console: invoke the heredoc as `gosu 10001:10001 python -`
python - <<'PY'
import os
from pathlib import Path
root = Path('/data')
probe = root / '.northflank-verify-1515315'
if probe.is_symlink() or not probe.is_file():
    raise SystemExit('PROBE_CLEANUP=FAIL reason=unexpected_path_type')
probe.unlink()
fd = os.open(root, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
try:
    os.fsync(fd)
finally:
    os.close(fd)
print('PROBE_CLEANUP=PASS')
PY
```

The normal restart confirms that the process can reload and continue using valid persisted state. Do **not** corrupt the production primary state to force backup recovery. Backup fallback under injected corruption remains covered by automated regression tests, not by destructive production probing.

## Provider connectivity using deployed configuration

Run this once, after the service is stable, in the attached terminal as UID 10001. It makes the application's minimal configured provider preflight request (currently the `--test-ai` path). It prints only pass/fail and exception class; it does not print the configured model, exception body, endpoint, environment, or any key. No finding/report submission or target request is made.

```sh
# Root console: invoke the heredoc as `gosu 10001:10001 python -`
python - <<'PY'
from hunter350.ai_analysis import test_ai_provider_connections
try:
    test_ai_provider_connections()
except Exception as exc:
    print('PROVIDER_CONNECTIVITY=FAIL')
    print('SANITIZED_FAILURE_TYPE=' + type(exc).__name__)
    raise SystemExit(1)
else:
    print('PROVIDER_CONNECTIVITY=PASS')
PY
```

Expected: `PROVIDER_CONNECTIVITY=PASS`. If it fails, report only the two printed lines and the corresponding Northflank deployment ID. Do not paste provider response bodies, request headers, secret names with values, or URLs. Investigate the secret configuration and provider availability in Northflank's UI without copying values into chat.

## Failure conditions

Mark the run **FAIL** (not “mostly healthy”) if any of the following occur:

- build provenance cannot prove the exact source SHA or immutable image digest;
- memory limit is not 512 MiB; memory metrics/counters are unavailable; an OOM counter increases; usage reaches the limit; or the worker restarts during the observed normal workload;
- `/data` is not a real mount, UID 10001 cannot write/read, owner/mode are unexpected, fsync/readback fails, or the verification file disappears/changes after restart;
- research state is malformed, unreadable, unexpectedly reset, or a normal post-restart cycle fails to initialize it;
- the duplicate no-op probe is not refused, or the restarted worker does not reacquire the lock;
- health remains unhealthy/stale, worker heartbeat is not refreshed, or provider probe does not pass;
- any secret appears in pasted evidence (remove/redact it before sending).

## Evidence to return

Paste back only:

1. source commit, build ID, deployment ID, immutable image digest, configured memory limit and volume mount path;
2. redacted startup lines listed above and the `--health` JSON;
3. memory sampler `START`/`SUMMARY` lines and Northflank metric graph values/timestamps, including OOM counter deltas;
4. pre/post `/data` probe JSON (including SHA-256, UID, mode, mount flag) and cleanup result;
5. pre/post research-state metadata JSON (counts/hash only), plus whether a normal post-restart cycle completed;
6. duplicate probe's exact refusal line and exit code before and after restart;
7. provider `PASS` or `FAIL` and sanitized failure type only.

Remove any unrelated target/program URLs or sensitive identifiers from logs. Do not paste screenshots of secret configuration. Northflank verification remains **unverified** until this evidence is reviewed against the exact deployed image and service instance.
