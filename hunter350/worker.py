"""Long-running autonomous research worker with quota-aware backoff."""
from __future__ import annotations

import os
import signal
import hashlib
import json
import sys
import threading
import time
from pathlib import Path
from collections.abc import Callable

from .autonomous import run_autonomous_hunt
from .ai_analysis import configured_ai_provider_status
from .capability_audit import build_capability_snapshot
from .approved_fixture_validators import fixture_readiness
from .chain_fixture_adapter import chain_fixture_readiness
from .account_vault import AccountVault, AccountVaultError
from .browser import browser_runtime_healthcheck
from .alerts import smtp_healthcheck
from .upstream_tools import tool_status
from .research_knowledge import KnowledgeStore, KnowledgeStoreError


def _runtime_build_identity() -> dict:
    """Fingerprint the code actually loaded by this container for deployment diagnosis."""
    revision = next((os.getenv(name, "").strip() for name in (
        "HUNTER350_BUILD_REVISION", "NORTHFLANK_GIT_COMMIT_SHA",
        "SOURCE_COMMIT", "GIT_COMMIT", "GITHUB_SHA", "VCS_REF",
    ) if os.getenv(name, "").strip()), "")
    digest = hashlib.sha256()
    for filename in (
        "worker.py", "autonomous.py", "policy.py", "scope.py", "scope_guard.py",
        "engine.py", "wildcard_discovery.py", "upstream_tools.py", "safe_http.py",
        "surface.py", "hackerone.py", "asset_workflows.py", "capability_audit.py",
        "evidence_provenance.py", "runtime_health.py", "nuclei_runner.py",
        "validation.py", "autonomous_validation.py", "ssrf_validation.py",
        "live_proof_registry.py", "class_validators.py", "chain_fixture_adapter.py",
        "research_memory.py", "research_knowledge.py", "research_resources.py", "ai_analysis.py",
        "approved_fixture_validators.py", "browser.py", "alerts.py", "terminal.py",
    ):
        path = Path(__file__).with_name(filename)
        digest.update(filename.encode("utf-8"))
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(b"UNREADABLE")
    repository_root = Path(__file__).resolve().parents[1]
    for relative in (
        "resources/knowledge/xss_research_notes.json",
        "resources/payloads/reference_xss_payloads.json",
    ):
        digest.update(relative.encode("utf-8"))
        try:
            digest.update((repository_root / relative).read_bytes())
        except OSError:
            digest.update(b"UNREADABLE")
    return {
        "revision": revision[:80] if revision else "not-provided-by-platform",
        "source_sha256": digest.hexdigest(),
        "python": sys.version.split()[0],
    }


def _heartbeat_loop(stop_event: threading.Event) -> None:
    """Refresh a persistent worker heartbeat until shutdown; never kill the worker on I/O errors."""
    heartbeat = Path(os.getenv("HUNTER350_WORKER_HEARTBEAT", "/data/worker.heartbeat"))
    while not stop_event.is_set():
        try:
            heartbeat.parent.mkdir(parents=True, exist_ok=True)
            heartbeat.touch()
        except OSError as exc:
            print("Worker heartbeat write failed: error_type=" + type(exc).__name__ + ".", flush=True)
        stop_event.wait(30)


def _write_cycle_progress(phase: str, cycle: int) -> None:
    """Persist whether the worker is actively processing a cycle or intentionally idle."""
    heartbeat_path = Path(os.getenv("HUNTER350_WORKER_HEARTBEAT", "/data/worker.heartbeat"))
    path = Path(os.getenv("HUNTER350_WORKER_CYCLE_PROGRESS", str(heartbeat_path.with_name("worker-cycle.json"))))
    if phase not in {"RUNNING", "IDLE"}:
        raise ValueError("Invalid worker cycle phase.")
    payload = json.dumps({
        "phase": phase,
        "cycle": max(0, int(cycle)),
        "updated_at": time.time(),
    }, sort_keys=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(payload + "\n", encoding="utf-8")
        os.replace(temporary, path)
    except OSError as exc:
        print("Worker cycle-progress write failed: error_type=" + type(exc).__name__ + ".", flush=True)
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def _interval_seconds() -> int:
    """Use a fixed one-second cooperative yield; deployment env cannot add long idle gaps.

    Target request pacing and server Retry-After windows are enforced separately.
    This scheduler yield is not a target-request rate limit.
    """
    return 1


def _quota_backoff(previous: int) -> int:
    """Return an exponential retry delay for quota failures escaping a research cycle."""
    try:
        configured = int(os.getenv("HUNTER350_QUOTA_MAX_BACKOFF_SECONDS", "86400"))
    except (TypeError, ValueError):
        configured = 86400
    maximum = max(60, min(configured, 172800))
    return min(maximum, max(60, previous * 2 if previous else 60))


def _is_quota_limited(exc: Exception) -> bool:
    """Recognize provider/API quota exhaustion without treating arbitrary errors as quota."""
    message = str(exc).lower()
    return any(token in message for token in (
        "rate limit", "quota", "resource_exhausted", "too many requests",
        "http 429", "http_429", "daily limit", "lebrel_daily_text_limit_reached",
    ))


def _startup_ai_healthcheck() -> None:
    """Report configured AI providers without making a billable test request."""
    capability = build_capability_snapshot()
    counts = capability.get("class_status_counts", {})
    print("Vulnerability-class capability inventory: " + str(capability.get("classes_total", 0)) +
          " classes; " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())) +
          ". Readiness is not proof; findings require class-specific evidence.", flush=True)
    fixture = fixture_readiness()
    fixture_ready = len(fixture.get("ready_classes", []))
    fixture_blocked = fixture.get("blocked_classes", {})
    blocked_reasons = {}
    for reason in fixture_blocked.values():
        blocked_reasons[reason] = blocked_reasons.get(reason, 0) + 1
    print(
        "Approved fixture configuration: "
        f"configured={fixture.get('configured') is True}; "
        f"auto_configured={fixture.get('auto_configured') is True}; "
        f"ready_classes={fixture_ready}; "
        f"blocked_classes={len(fixture_blocked)}; "
        f"blocked_reasons={blocked_reasons or 'none'}; "
        "service_url_value=REDACTED.",
        flush=True,
    )
    chain = chain_fixture_readiness()
    print(
        "Approved chain-edge fixture configuration: "
        f"ready={chain.get('ready') is True}; status={chain.get('status')}; "
        f"configured_edges={chain.get('configured_edges', 0)}; "
        f"auto_configured={chain.get('auto_configured') is True}.",
        flush=True,
    )
    try:
        knowledge = KnowledgeStore()
        seeded = knowledge.seed_builtin_knowledge()
        knowledge_status = knowledge.stats()
        print(
            "Research knowledge store: "
            f"status=READY; catalog_classes={seeded['classes']}; "
            f"new_catalog_entries={seeded['inserted']}; "
            f"xss_research_notes_added={seeded.get('xss_notes_inserted', 0)}; "
            f"test_events={knowledge_status['counts']['test_ledger']}; "
            f"false_positive_traps={knowledge_status['counts']['false_positives']}; "
            f"anomalies={knowledge_status['counts']['anomalies']}. "
            "References remain untrusted planning context, never proof or authorization.",
            flush=True,
        )
    except KnowledgeStoreError:
        print(
            "Research knowledge store: DEGRADED; research may continue, "
            "and queued test history will retry on the next validation write.",
            flush=True,
        )
    upstream = tool_status()
    print("Upstream reconnaissance tools: " + ", ".join(
        f"{name}={'READY' if row.get('available') else 'MISSING'}@{row.get('expected_version')}"
        for name, row in sorted(upstream.items())
    ) + "; all outputs remain signal-only and scope-filtered.", flush=True)
    status = configured_ai_provider_status()
    configured = status.get("configured", [])
    if configured:
        print("AI provider configuration: mode=" + str(status.get("mode")) +
              " configured=" + ",".join(configured) +
              " (no startup inference request sent).", flush=True)
    else:
        print("AI provider configuration: NO_KEYS_CONFIGURED; add LEBREL_API_KEY, GEMINI_API_KEY, or GROQ_API_KEY.", flush=True)


def _startup_vault_healthcheck() -> None:
    """Report encrypted-vault readiness without exposing secrets or writing the vault."""
    if not os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip():
        print("Account vault: NOT_CONFIGURED; encrypted account storage is unavailable.", flush=True)
        return
    try:
        status = AccountVault().health_status()
        print(
            "Account vault: "
            f"status={status['status']}; key_valid={status['key_valid']}; "
            f"path={status['path']}; data_mount_active={status['data_mount_active']}; "
            f"vault_file_exists={status['vault_file_exists']}; "
            f"decryptable={status['decryptable']}; file_mode={status['file_mode']}. "
            "Credential values and encryption key are never logged.",
            flush=True,
        )
    except AccountVaultError:
        print("Account vault: UNAVAILABLE; key or stored vault could not be validated. "
              "Credential values and encryption key are never logged.", flush=True)


def _startup_browser_healthcheck() -> None:
    """Verify Chromium can launch with sandbox requested, without network navigation."""
    result = browser_runtime_healthcheck()
    status = str(result.get("status") or "UNKNOWN")
    if status == "READY":
        print(
            f"Browser runtime: status=READY; chromium_version={result.get('version')}; "
            f"sandbox_requested={result.get('sandbox_requested') is True}; "
            "network_navigation=none.",
            flush=True,
        )
    else:
        print(
            f"Browser runtime: status={status}; "
            f"sandbox_requested={result.get('sandbox_requested') is True}; "
            f"error_type={result.get('error_type', 'none')}; "
            "browser research will remain incomplete until runtime is healthy.",
            flush=True,
        )


def _startup_notification_healthcheck() -> None:
    """Report SMTP configuration and optionally verify transport/auth without sending."""
    required = ("SMTP_HOST", "SMTP_USER", "SMTP_APP_PASSWORD")
    missing = [name for name in required if not os.getenv(name, "").strip()]
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
        valid_port = 1 <= port <= 65535
    except (TypeError, ValueError):
        valid_port = False
    recipient_ready = bool(os.getenv("ALERT_TO", "Ineed2pnaga@gmail.com").strip())
    configured = not missing and valid_port and recipient_ready
    if not configured:
        print("Email configuration: configured=False; missing=" +
              (",".join(missing) if missing else "none") +
              "; port_valid=" + str(valid_port) +
              "; recipient_configured=" + str(recipient_ready) +
              "; delivery=NOT_TESTED.", flush=True)
        return
    if os.getenv("HUNTER350_SMTP_PROBE", "false").strip().lower() != "true":
        print("Email configuration: configured=True; transport_probe=DISABLED; "
              "delivery=NOT_TESTED (no startup email sent).", flush=True)
        return
    try:
        result = smtp_healthcheck()
        print("Email transport: status=" + str(result.get("status")) +
              "; message_sent=false; delivery_receipt=NOT_VERIFIED.", flush=True)
    except Exception as exc:
        print("Email transport: UNAVAILABLE; error_type=" + type(exc).__name__ +
              "; message_sent=false.", flush=True)


def _run_startup_checks() -> None:
    """Run each diagnostic independently; a broken optional probe must not stop research."""
    checks = (
        ("AI/capability", _startup_ai_healthcheck),
        ("account vault", _startup_vault_healthcheck),
        ("browser", _startup_browser_healthcheck),
        ("notifications", _startup_notification_healthcheck),
    )
    for name, check in checks:
        try:
            check()
        except Exception as exc:
            print(
                f"Startup diagnostic unavailable: component={name}; "
                f"error_type={type(exc).__name__}; worker_startup=CONTINUES.",
                flush=True,
            )


def run_worker(
    interval_seconds: int | None = None,
    *,
    max_cycles: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    hunt_fn: Callable[[], int] = run_autonomous_hunt,
) -> int:
    """Run continuously; quota exhaustion pauses work and retries, not exits."""
    interval = _interval_seconds() if interval_seconds is None else max(1, min(int(interval_seconds), 5))
    stop = threading.Event()
    quota_delay = 0

    def request_stop(signum, frame):
        print(f"Worker received signal {signum}; stopping after the current research cycle.", flush=True)
        stop.set()

    previous = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[sig] = signal.signal(sig, request_stop)
        except ValueError:
            previous = {}
            break

    cycles = 0
    heartbeat_stop = threading.Event()
    heartbeat_thread = threading.Thread(target=_heartbeat_loop, args=(heartbeat_stop,), daemon=True)
    try:
        heartbeat_thread.start()
        identity = _runtime_build_identity()
        print(
            "Hunter350 runtime identity: "
            f"revision={identity['revision']}; source_sha256={identity['source_sha256']}; "
            f"python={identity['python']}.",
            flush=True,
        )
        print(f"Worker scheduler: interval_seconds={interval}; heartbeat_path={os.getenv('HUNTER350_WORKER_HEARTBEAT', '/data/worker.heartbeat')}.", flush=True)
        _run_startup_checks()
        while not stop.is_set() and (max_cycles is None or cycles < max_cycles):
            cycles += 1
            print(f"Research cycle {cycles} starting; autonomous queue enabled.", flush=True)
            quota_limited = False
            _write_cycle_progress("RUNNING", cycles)
            try:
                try:
                    result = hunt_fn()
                    print(f"Research cycle {cycles} finished with status {result}.", flush=True)
                except Exception as exc:
                    quota_limited = _is_quota_limited(exc)
                    print(f"Research cycle {cycles} failed: {type(exc).__name__}.", flush=True)
            finally:
                _write_cycle_progress("IDLE", cycles)
            if max_cycles is not None and cycles >= max_cycles:
                break
            if quota_limited:
                # Provider-specific failures are normally isolated by ai_analysis and
                # returned as deferred work. If exhaustion escapes the full cycle,
                # avoid a one-second retry storm; keep the worker alive and retry with
                # bounded exponential backoff. Other failures retain the normal yield.
                quota_delay = _quota_backoff(quota_delay)
                wait_for = quota_delay
                print(
                    f"Research cycle quota-limited; retry_in_seconds={wait_for}; "
                    "worker remains running.",
                    flush=True,
                )
            else:
                quota_delay = 0
                wait_for = interval
            # A short yield prevents a hot loop while keeping the continuous worker responsive.
            stop.wait(wait_for) if sleep_fn is time.sleep else sleep_fn(wait_for)
    finally:
        heartbeat_stop.set()
        if heartbeat_thread.is_alive():
            heartbeat_thread.join(timeout=2)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0
