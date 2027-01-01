"""Long-running autonomous research worker with quota-aware backoff."""
from __future__ import annotations

import fcntl
import hashlib
import os
import pathlib
import re
import signal
import stat
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from .account_vault import AccountVault, AccountVaultError
from .ai_analysis import provider_runtime_status
from .alerts import smtp_healthcheck
from .approved_fixture_validators import fixture_readiness
from .autonomous import run_autonomous_hunt_detailed
from .branding import AGENT_NAME
from .browser import browser_runtime_preflight
from .capability_audit import build_capability_snapshot
from .chain_fixture_adapter import chain_fixture_readiness
from .deployment_provenance import deployment_identity
from .log_context import emit as emit_log
from .log_context import set_fields as set_log_fields
from .program_library import ProgramLibraryError
from .research_knowledge import KnowledgeStore, KnowledgeStoreError
from .research_memory import MemoryError as ResearchMemoryError
from .resource_guard import memory_snapshot, process_memory_top, release_process_memory
from .upstream_tools import tool_status


def _acquire_worker_lock():
    """Hold an exclusive process lock so duplicate worker processes cannot overlap."""
    configured_path = os.getenv("HUNTER350_WORKER_LOCK_PATH", "").strip()
    if configured_path:
        lock_path = Path(configured_path)
    else:
        data_root = Path("/data")
        if data_root.is_dir() and os.access(data_root, os.W_OK):
            lock_path = data_root / "worker.lock"
        else:
            lock_path = Path(tempfile.gettempdir()) / "hunter350-worker.lock"
    if lock_path.parent.is_symlink():
        raise OSError("worker lock parent must not be a symlink")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(lock_path, flags, 0o600)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise OSError("worker lock must be a single-link regular file")
        os.fchmod(descriptor, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.ftruncate(descriptor, 0)
        os.write(descriptor, f"{os.getpid()}".encode("ascii"))
        return os.fdopen(descriptor, "a+")
    except Exception:
        os.close(descriptor)
        raise


def _runtime_build_identity() -> dict:
    """Combine validated image-build labels, platform metadata, and code fingerprint."""
    identity = deployment_identity()
    digest = hashlib.sha256()
    module_paths = sorted(Path(__file__).parent.glob("*.py"), key=lambda path: path.name)
    for path in module_paths:
        digest.update(path.name.encode("utf-8"))
        try:
            digest.update(path.read_bytes())
        except OSError:
            digest.update(b"UNREADABLE")
    return {
        **identity,
        "source_sha256": digest.hexdigest(),
        "python_module_count": len(module_paths),
        "python": sys.version.split()[0],
    }


_MEMORY_EVENT_KEYS = ("max", "high", "oom", "oom_kill", "oom_group_kill")


def _memory_event_deltas(previous: object, current: object) -> dict:
    """Per-cycle deltas for cgroup-v2 ``memory.events`` counters.

    The counters are cumulative for the cgroup's lifetime; the delta is
    the pressure attributable to the bracketed window. ``max`` counts
    times usage was about to exceed ``memory.max`` (kernel cgroup-v2
    semantics) — it is not a count of successful reclamations and does
    not identify what was reclaimed. Semantics per counter:

    - both samples present and current >= previous: current - previous
    - current < previous (counter reset/restart inside the window):
      the current value (counts since the reset — a lower bound)
    - either sample missing or non-integer: ``None`` (unknown, never
      silently zero)
    """
    deltas: dict[str, int | None] = {}
    for key in _MEMORY_EVENT_KEYS:
        before = previous.get(key) if isinstance(previous, dict) else None
        after = current.get(key) if isinstance(current, dict) else None
        if isinstance(before, bool) or isinstance(after, bool) \
                or not isinstance(before, int) or not isinstance(after, int):
            deltas[key] = None
        elif after >= before:
            deltas[key] = after - before
        else:
            deltas[key] = after
    return deltas


def _peak_delta_mb(previous: object, current: object) -> int | None:
    """New cgroup high-water since the previous cycle snapshot.

    ``memory.peak`` is a lifetime-max scalar, not a per-cycle gauge:
    once it saturates (e.g. at the cgroup limit) its delta stays zero
    even if pressure recurs every cycle. Recurring pressure is visible
    in the ``memory.events`` ``max``/``high`` deltas instead. None when
    either sample is unknown.
    """
    if isinstance(previous, int) and isinstance(current, int):
        return max(0, current - previous)
    return None


def _log_cgroup_memory_snapshot(label: str) -> None:
    """Emit a small periodic cgroup snapshot so pressure before an OOM remains observable."""
    try:
        pressure = memory_snapshot()
        print(
            f"Worker cgroup memory {label}: "
            f"current={pressure.get('current_mb', 'unknown')}MB; "
            f"peak={pressure.get('memory_peak_mb', 'unknown')}MB; "
            f"limit={pressure.get('limit_mb', 'unknown')}MB; "
            f"available={pressure.get('available_mb', 'unknown')}MB; "
            f"effective={pressure.get('effective_current_mb', pressure.get('current_mb', 'unknown'))}MB; "
            f"memory_events={pressure.get('memory_events') or 'unavailable'}; "
            f"memory_stat_mb={pressure.get('memory_stat_mb') or 'unavailable'}; "
            f"top_process_rss={process_memory_top()}." ,
            flush=True,
        )
    except Exception as exc:  # noqa: BLE001 - diagnostics must never interrupt worker lifecycle
        print(
            f"Worker cgroup memory {label} unavailable: error_type={type(exc).__name__}.",
            flush=True,
        )


_MAIN_PROGRESS_LOCK = threading.Lock()
_MAIN_PROGRESS = time.monotonic()


def _mark_worker_progress() -> None:
    """Record progress by the main worker thread, not by the heartbeat thread."""
    global _MAIN_PROGRESS
    with _MAIN_PROGRESS_LOCK:
        _MAIN_PROGRESS = time.monotonic()


def _heartbeat_max_stall_seconds() -> int:
    try:
        configured = int(os.getenv("HUNTER350_HEARTBEAT_MAX_STALL_SECONDS", "1800"))
    except (TypeError, ValueError):
        configured = 1800
    return max(300, min(configured, 14400))


def _heartbeat_loop(stop_event: threading.Event) -> None:
    """Refresh heartbeat only while the main worker thread is making progress."""
    heartbeat = Path(os.getenv("HUNTER350_WORKER_HEARTBEAT", "/data/worker.heartbeat"))
    max_stall = _heartbeat_max_stall_seconds()
    stale_reported = False
    while not stop_event.is_set():
        with _MAIN_PROGRESS_LOCK:
            last_progress = _MAIN_PROGRESS
        stale = time.monotonic() - last_progress > max_stall
        if stale:
            if not stale_reported:
                print(f"Worker heartbeat suppressed: main thread stalled beyond {max_stall}s.", flush=True)
                stale_reported = True
        else:
            try:
                if heartbeat.parent.is_symlink():
                    raise OSError("heartbeat parent must not be a symlink")
                heartbeat.parent.mkdir(parents=True, exist_ok=True)
                descriptor = os.open(
                    heartbeat,
                    os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                    0o600,
                )
                try:
                    metadata = os.fstat(descriptor)
                    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                        raise OSError("heartbeat must be a single-link regular file")
                    os.fchmod(descriptor, 0o600)
                finally:
                    os.close(descriptor)
                os.utime(heartbeat, None, follow_symlinks=False)
                stale_reported = False
            except OSError as exc:
                print("Worker heartbeat write failed: error_type=" + type(exc).__name__ + ".", flush=True)
        if stop_event.wait(30):
            break
        _log_cgroup_memory_snapshot("periodic")


def _exception_location(exc: Exception) -> str:
    """Return the deepest source location without logging exception contents."""
    trace = exc.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    if trace is None:
        return "unknown"
    return f"{Path(trace.tb_frame.f_code.co_filename).name}:{trace.tb_lineno}"


def _safe_exception_detail(exc: Exception) -> str:
    """Expose only bounded, non-sensitive recovery diagnostics and safe missing keys."""
    if isinstance(exc, ProgramLibraryError):
        code = getattr(exc, "diagnostic_code", "")
        if not isinstance(code, str) or not re.fullmatch(r"[a-z0-9_]{1,48}", code):
            code = "manual_library_error"
        detail = getattr(exc, "diagnostic_detail", "")
        if isinstance(detail, str) and re.fullmatch(
            r"[A-Za-z0-9_.:,;-]{1,240}", detail
        ):
            return f"diagnostic={code}; failed_seeds={detail}"
        return f"diagnostic={code}"
    if isinstance(exc, ResearchMemoryError):
        # ResearchMemoryError contains only snapshot filenames, byte sizes, and
        # parser/OS failure classes. Never emit arbitrary exception messages.
        detail = re.sub(r"[^A-Za-z0-9_.:/=; \[\]-]", "?", str(exc))
        return detail[:500]
    if not isinstance(exc, KeyError) or not exc.args:
        return ""
    key = exc.args[0]
    if isinstance(key, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", key):
        return f"missing_key={key}"
    return f"missing_key_type={type(key).__name__}"


def _interval_seconds() -> int:
    """Return a bounded idle delay between continuous research cycles.

    A one-second full-cycle loop repeatedly rediscovers programs and refreshes
    public intelligence even when there is no new work. Keep continuous research
    responsive without creating avoidable API traffic or a worker hot loop.
    Target request pacing and server Retry-After windows remain independently enforced.
    """
    try:
        configured = int(os.getenv("HUNTER350_WORKER_INTERVAL_SECONDS", "60"))
    except (TypeError, ValueError):
        configured = 60
    return max(30, min(configured, 300))


def _deferred_wait_seconds(next_wakeup_seconds: object, interval: int) -> int:
    """Bound a deferred cycle's wait by its reported retry deadline.

    A deferred cycle means no program is currently due; the next cycle
    only becomes useful at the earliest retry/rate-limit deadline, so
    wake there instead of after a fixed interval (which could start
    eligible research minutes late). The wait is capped at one hour so
    a corrupt far-future deadline still gets periodic rechecks, and
    floored at one second so an already-expired deadline cannot spin.
    Hunters that report no deadline keep the historical bounded recheck.
    Backoff deadlines themselves are never altered here.
    """
    try:
        value = float(next_wakeup_seconds)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return max(interval, 300)
    if value != value or value in (float("inf"), float("-inf")):
        return max(interval, 300)
    return max(1, min(3600, int(value)))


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


def _program_library_backoff(previous: int) -> int:
    """Back off repeated manual program-library failures without a hot loop."""
    try:
        configured = int(os.getenv("HUNTER350_PROGRAM_LIBRARY_MAX_BACKOFF_SECONDS", "900"))
    except (TypeError, ValueError):
        configured = 900
    maximum = max(60, min(configured, 3600))
    return min(maximum, max(60, previous * 2 if previous else 60))


def _state_recovery_backoff(previous: int) -> int:
    """Back off persistently broken state storage without restarting the worker."""
    try:
        configured = int(os.getenv("HUNTER350_STATE_MAX_BACKOFF_SECONDS", "3600"))
    except (TypeError, ValueError):
        configured = 3600
    maximum = max(60, min(configured, 86400))
    return min(maximum, max(60, previous * 2 if previous else 60))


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
    status = provider_runtime_status()
    configured = status.get("configured", [])
    if configured:
        provider_rows = status.get("providers", {})
        health = ", ".join(
            f"{name}=configured:{row.get('configured')};cooldown:{row.get('cooling_down')};"
            f"retry_in:{row.get('retry_in_seconds', 0)}s;failures:{row.get('consecutive_failures', 0)};"
            f"last_error:{row.get('last_error') or 'none'}"
            for name, row in sorted(provider_rows.items()) if row.get("configured")
        )
        budget = status.get("lebrel_text_budget", {})
        print("AI provider configuration: mode=" + str(status.get("mode")) +
              " configured=" + ",".join(configured) + "; " + health +
              f"; lebrel_daily_budget={budget.get('used', 0)}/{budget.get('limit', 0)};"
              " no startup inference request sent.", flush=True)
    else:
        print("AI provider configuration: NO_KEYS_CONFIGURED; no startup inference request sent.", flush=True)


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
    except AccountVaultError as exc:
        # Diagnose without secrets: which input failed (key missing/invalid)
        # versus storage (mount/writable), so misconfiguration is visible.
        # AccountVault reads the environment on every construction; a mismatch
        # here means the active process has not received the right key or the
        # persisted ciphertext was created under a different key.
        key_present = bool(os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip())
        fernet_valid = False
        if key_present:
            try:
                from cryptography.fernet import Fernet
                Fernet(os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").encode("ascii"))
                fernet_valid = True
            except ValueError:  # malformed key material / non-ascii
                fernet_valid = False
        mount_active = pathlib.Path("/data").is_mount()
        vault_parent_writable = os.access("/data", os.W_OK) if mount_active else None
        key_len = len(os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip()) if key_present else 0
        print(
            "Account vault: UNAVAILABLE; key or stored vault could not be validated. "
            f"diagnostic={str(exc)[:120]}; key_present={key_present}; key_length={key_len} "
            f"(valid Fernet keys are 44 chars); fernet_valid={fernet_valid}; "
            f"data_mount_active={mount_active}; data_writable={vault_parent_writable}. "
            "Credential values and encryption key are never logged.", flush=True)
        if key_present and not fernet_valid:
            print(
                "Account vault fix: replace HUNTER350_ACCOUNT_VAULT_KEY with the output of "
                "python3 -c \"from cryptography.fernet import Fernet; "
                "print(Fernet.generate_key().decode())\" (no quotes, no spaces, no newline).",
                flush=True)


def _startup_browser_healthcheck() -> bool:
    """Verify the browser executable exists without launching Chromium at startup."""
    result = browser_runtime_preflight()
    status = str(result.get("status") or "UNKNOWN")
    browser_ready = status == "READY"
    if status == "READY":
        print(
            f"Browser runtime: status=READY; "
            f"chromium_executable={result.get('browser_executable', 'available')}; "
            f"sandbox_requested={result.get('sandbox_requested') is True}; "
            f"startup_launch_probe={result.get('startup_navigation_probe', 'DEFERRED_TO_GUARDED_RESEARCH')}; "
            "scoped_navigation=POLICY_GATED; "
            "requests=scope-and-authorization-checked.",
            flush=True,
        )
    else:
        print(
            f"Browser runtime: status={status}; "
            f"sandbox_requested={result.get('sandbox_requested') is True}; "
            f"error_type={result.get('error_type', 'none')}; "
            f"error_detail={result.get('error_detail', 'unavailable')}; "
            f"browser_executable={result.get('browser_executable', 'unknown')}; "
            f"executable_exists={result.get('browser_executable_exists', 'unknown')}; "
            f"executable_executable={result.get('browser_executable_executable', 'unknown')}; "
            f"uid={result.get('uid', 'unknown')}; "
            f"user_namespace_max={result.get('user_namespace_max', 'unknown')}; "
            f"unprivileged_userns_clone={result.get('unprivileged_userns_clone', 'unknown')}; "
            f"seccomp_mode={result.get('seccomp_mode', 'unknown')}; "
            f"effective_capabilities={result.get('effective_capabilities', 'unknown')}; "
            "browser research will remain incomplete until runtime is healthy.",
            flush=True,
        )
    return browser_ready


def _startup_notification_healthcheck() -> None:
    """Report SMTP configuration and durable report-outbox state without sending."""
    try:
        from .email_outbox import outbox_summary
        summary = outbox_summary()
        print(
            "Email outbox: "
            + ", ".join(f"{key}={value}" for key, value in summary.items())
            + ".",
            flush=True,
        )
    except Exception as exc:  # noqa: BLE001 - diagnostic must not stop the worker
        print("Email outbox: UNAVAILABLE; error_type=" + type(exc).__name__ + ".", flush=True)
    required = ("SMTP_HOST", "SMTP_USER", "SMTP_APP_PASSWORD")
    missing = [name for name in required if not os.getenv(name, "").strip()]
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
        valid_port = 1 <= port <= 65535
    except (TypeError, ValueError):
        valid_port = False
    from .alerts import alert_recipient
    try:
        recipient = alert_recipient()
        recipient_ready = True
    except RuntimeError:
        recipient = "INVALID"
        recipient_ready = False
    configured = not missing and valid_port and recipient_ready
    if not configured:
        print("Email configuration: configured=False; missing=" +
              (",".join(missing) if missing else "none") +
              "; port_valid=" + str(valid_port) +
              "; recipient=" + recipient +
              "; delivery=NOT_TESTED.", flush=True)
        return
    if os.getenv("HUNTER350_SMTP_PROBE", "false").strip().lower() != "true":
        print("Email configuration: configured=True; recipient=" + recipient +
              "; transport_probe=DISABLED; delivery=NOT_TESTED (no startup email sent).", flush=True)
        return
    try:
        result = smtp_healthcheck()
        print("Email transport: status=" + str(result.get("status")) +
              "; recipient=" + recipient +
              "; healthcheck_only=true; report_delivery=WAITING_FOR_VALIDATED_FINDING; message_sent=false.", flush=True)
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        print("Email transport: UNAVAILABLE; error_type=" + type(exc).__name__ +
              "; healthcheck_only=true; report_delivery=WAITING_FOR_VALIDATED_FINDING; message_sent=false.", flush=True)


def _startup_sso_enrollment() -> None:
    """Import secret-file SSO sessions and report exact operator next steps.

    No-terminal (Northflank) enrollment: operator OAuth sign-in happens in
    the operator's own browser; the exported storage-state JSON is mounted
    as a secret file (``H350_SSO_ENROLL_FILE_A`` / ``_B``). This check
    imports and server-verifies those sessions into the encrypted vault
    and prints a value-free line per program naming the exact missing
    step. Diagnostics only — failures never block worker startup.
    """
    try:
        from .program_library import load_programs

        handles = sorted({
            str(program.get("handle") or "").strip()
            for program in (load_programs() or [])
            if isinstance(program, dict) and str(program.get("handle") or "").strip()
        })
    except Exception as exc:  # noqa: BLE001 - diagnostics must never block startup
        print(f"SSO enrollment: program list unavailable: error_type={type(exc).__name__}; "
              "worker_startup=CONTINUES.", flush=True)
        return
    if not handles:
        print("SSO enrollment: no programs configured; OAuth account sessions not applicable.",
              flush=True)
        return
    from .account_access import ensure_sso_sessions_verified
    from .sso_enrollment import (
        discover_identity_endpoint_candidates,
        identity_urls,
        import_configured_sso_files,
        sso_enrollment_report,
    )

    for handle in handles:
        try:
            imported = import_configured_sso_files(handle)
            verified = ensure_sso_sessions_verified(handle)
            report = sso_enrollment_report(handle)
            slots = report["slots"]
            steps = " | ".join(report["missing_steps"]) or "none"
            imported_text = ",".join(
                f"{label}={status}" for label, status in sorted(imported.items())
            ) or "no-secret-files-configured"
            print(
                f"SSO @{handle}: import={imported_text}; verified_ready={verified}; "
                f"A={slots['A']['validity']}; B={slots['B']['validity']}; "
                f"identity_endpoint={'configured' if report['identity_endpoint_configured'] else 'NOT_CONFIGURED'}; "
                f"missing_steps={steps}. Cookie values never logged.",
                flush=True,
            )
            if not identity_urls():
                candidates = discover_identity_endpoint_candidates(handle)
                for label, urls in sorted(candidates.items()):
                    for url in urls:
                        print(
                            f"SSO @{handle} account {label}: identity endpoint candidate "
                            f"returned an authenticated identity: {url}; set "
                            "H350_SSO_IDENTITY_URL to it and restart the worker.",
                            flush=True,
                        )
        except Exception as exc:  # noqa: BLE001 - diagnostics must never block startup
            print(f"SSO @{handle}: enrollment check unavailable: "
                  f"error_type={type(exc).__name__}; worker_startup=CONTINUES.", flush=True)


def _run_startup_checks() -> bool:
    """Run each diagnostic independently; a broken optional probe must not stop research."""
    checks = (
        ("AI/capability", _startup_ai_healthcheck),
        ("account vault", _startup_vault_healthcheck),
        ("sso enrollment", _startup_sso_enrollment),
        ("browser", _startup_browser_healthcheck),
        ("notifications", _startup_notification_healthcheck),
    )
    browser_ready = False
    for name, check in checks:
        before = memory_snapshot()
        error_type = "none"
        try:
            check_result = check()
            if name == "browser":
                browser_ready = check_result is True
        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
            error_type = type(exc).__name__
            if name == "browser":
                browser_ready = False
            print(
                f"Startup diagnostic unavailable: component={name}; "
                f"error_type={error_type}; worker_startup=CONTINUES.",
                flush=True,
            )
        finally:
            # Attribute startup allocations to the exact diagnostic. This is
            # cgroup-wide (including child processes and page cache), not just
            # the Python worker's RSS.
            after = memory_snapshot()
            before_mb = before.get("current_mb")
            after_mb = after.get("current_mb")
            delta = (
                after_mb - before_mb
                if isinstance(before_mb, int) and isinstance(after_mb, int)
                else "unknown"
            )
            stats = after.get("memory_stat_mb") or {}
            before_peak = before.get("memory_peak_mb")
            after_peak = after.get("memory_peak_mb")
            peak_increase = (
                max(0, after_peak - before_peak)
                if isinstance(before_peak, int) and isinstance(after_peak, int)
                else "unknown"
            )
            print(
                f"Startup memory stage [{name}]: "
                f"cgroup_before={before_mb}MB; cgroup_after={after_mb}MB; "
                f"delta={delta}MB; cgroup_peak_since_start={after_peak}MB; "
                f"new_high_water_delta={peak_increase}MB; "
                f"file_cache={stats.get('file', 'unknown')}MB; "
                f"anon={stats.get('anon', 'unknown')}MB; "
                f"kernel={stats.get('kernel', 'unknown')}MB; "
                f"process_rss_top={process_memory_top(3)}; error={error_type}.",
                flush=True,
            )
    return browser_ready


def run_worker(
    interval_seconds: int | None = None,
    *,
    max_cycles: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    hunt_fn: Callable[[], int | tuple[int, float | None]] = run_autonomous_hunt_detailed,
) -> int:
    """Run continuously; quota exhaustion pauses work and retries, not exits."""
    interval = _interval_seconds() if interval_seconds is None else max(1, min(int(interval_seconds), 5))
    stop = threading.Event()
    quota_delay = 0
    state_recovery_delay = 0
    program_library_delay = 0
    cycle_failure_count = 0
    boot_id = uuid.uuid4().hex
    previous_cycle_peak_mb: int | None = None
    previous_cycle_events: dict | None = None
    cycle_start_pressure: dict | None = None

    def request_stop(signum, frame):
        print(f"Worker received signal {signum}; stopping after the current research cycle.", flush=True)
        _log_cgroup_memory_snapshot(f"termination_signal_{signum}")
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
    worker_lock = None
    try:
        try:
            worker_lock = _acquire_worker_lock()
        except BlockingIOError:
            print("Worker lock is already held; refusing to start a concurrent worker instance.", flush=True)
            return 1
        except OSError as exc:
            print(f"Worker lock unavailable: error_type={type(exc).__name__}; refusing concurrent execution.", flush=True)
            return 1
        _mark_worker_progress()
        heartbeat_thread.start()
        identity = _runtime_build_identity()
        set_log_fields(
            deployment_revision=identity["revision"], boot_id=boot_id,
            cycle_id="startup", program_handle="none",
        )
        emit_log("worker_startup_identity", **identity, boot_id=boot_id)
        emit_log(
            "worker_scheduler_ready", interval_seconds=interval,
            single_instance_lock="HELD", research_concurrency=1,
            heartbeat_path=os.getenv("HUNTER350_WORKER_HEARTBEAT", "/data/worker.heartbeat"),
        )
        try:
            pressure = memory_snapshot()
            # Baseline for cycle-1 attribution: without it the first
            # cycle has no delta reference at all.
            if isinstance(pressure.get("memory_peak_mb"), int):
                previous_cycle_peak_mb = pressure["memory_peak_mb"]
            if isinstance(pressure.get("memory_events"), dict):
                previous_cycle_events = pressure["memory_events"]
            events = pressure.get("memory_events", {})
            print(
                "Worker cgroup memory diagnostic: "
                f"current={pressure.get('current_mb', 'unknown')}MB; "
                f"peak={pressure.get('memory_peak_mb', 'unknown')}MB; "
                f"limit={pressure.get('limit_mb', 'unknown')}MB; "
                f"available={pressure.get('available_mb', 'unknown')}MB; "
                f"memory_events={events or 'unavailable'}; "
                "oom_kill_counter_is_cumulative_for_this_cgroup=true.",
                flush=True,
            )
        except Exception as exc:  # noqa: BLE001 - diagnostics must never block startup
            print("Worker cgroup memory diagnostic unavailable: error_type="
                  + type(exc).__name__ + ".", flush=True)
        browser_ready = _run_startup_checks()
        _mark_worker_progress()
        if (os.getenv("HUNTER350_BROWSER_REQUIRED", "false").strip().lower() == "true"
                and not browser_ready):
            print(
                "Worker readiness gate failed: required_browser=NOT_READY; "
                "worker_cycle=NOT_STARTED.",
                flush=True,
            )
            return 1
        while not stop.is_set() and (max_cycles is None or cycles < max_cycles):
            cycles += 1
            try:
                cycle_start_pressure = memory_snapshot()
            except Exception:  # noqa: BLE001 - diagnostics must never break the cycle
                cycle_start_pressure = None
            cycle_id = f"{boot_id}:{cycles:06d}"
            set_log_fields(cycle_id=cycle_id, program_handle="none")
            _mark_worker_progress()
            emit_log("research_cycle_started", cycle_number=cycles, queue_enabled=True)
            quota_limited = False
            cycle_failed = False
            cycle_deferred = False
            state_recovery_failed = False
            program_library_failed = False
            next_wakeup_seconds: float | None = None
            try:
                result = hunt_fn()
                # Detailed hunters report (exit_code, next_wakeup_seconds);
                # bare-int hunters keep working with no deadline reported.
                if isinstance(result, tuple) and len(result) == 2:
                    result, next_wakeup_seconds = result
                _mark_worker_progress()
                cycle_deferred = result == 2
                cycle_failed = result not in {0, 2}
                if not cycle_failed:
                    state_recovery_delay = 0
                    program_library_delay = 0
                    cycle_failure_count = 0
                else:
                    cycle_failure_count += 1
                emit_log(
                    "research_cycle_finished", cycle_number=cycles,
                    cycle_status=("FAILED" if cycle_failed else "DEFERRED" if cycle_deferred else "SUCCEEDED"),
                    exit_status=result,
                )
            except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                cycle_failed = True
                cycle_failure_count += 1
                program_library_failed = isinstance(exc, ProgramLibraryError)
                # Manual program-library failures use the short discovery retry
                # window, not the much longer AI/provider quota cooldown.
                quota_limited = _is_quota_limited(exc) and not program_library_failed
                state_recovery_failed = isinstance(exc, ResearchMemoryError)
                detail = _safe_exception_detail(exc)
                suffix = f"; {detail}" if detail else ""
                _mark_worker_progress()
                emit_log(
                    "research_cycle_failed", cycle_number=cycles,
                    exception_type=type(exc).__name__, error_at=_exception_location(exc),
                    detail=suffix.lstrip("; ") or "unavailable",
                )
                try:
                    from .cycle_events import append_cycle_event as _append_trail_event
                    from .research_memory import DEFAULT_PATH as _STATE_DEFAULT_PATH

                    _append_trail_event(
                        os.getenv("HUNTER350_RESEARCH_STATE", _STATE_DEFAULT_PATH),
                        "cycle_finished", outcome="FAILED",
                        exception_type=type(exc).__name__)
                except Exception:  # noqa: BLE001 - diagnostics must never block the worker
                    pass
            try:
                reclaimed = release_process_memory()
                _mark_worker_progress()
                pressure = memory_snapshot()
                _cycle_peak_mb = pressure.get("memory_peak_mb")
                _peak_delta = _peak_delta_mb(previous_cycle_peak_mb, _cycle_peak_mb)
                if isinstance(_cycle_peak_mb, int):
                    previous_cycle_peak_mb = _cycle_peak_mb
                _start_events = (cycle_start_pressure or {}).get("memory_events") \
                    if isinstance(cycle_start_pressure, dict) else None
                _events_delta = _memory_event_deltas(
                    _start_events if isinstance(_start_events, dict)
                    else previous_cycle_events,
                    pressure.get("memory_events"))
                if isinstance(pressure.get("memory_events"), dict):
                    previous_cycle_events = pressure["memory_events"]
                print(
                    f"Worker cgroup memory after cycle {cycles}: "
                    f"process_memory_trimmed={reclaimed}; "
                    f"current={pressure.get('current_mb', 'unknown')}MB; "
                    f"peak={pressure.get('memory_peak_mb', 'unknown')}MB; "
                    f"peak_delta_since_last_cycle={_peak_delta if _peak_delta is not None else 'unknown'}MB; "
                    f"working_set={pressure.get('working_set_mb', 'unknown')}MB; "
                    f"limit={pressure.get('limit_mb', 'unknown')}MB; "
                    f"available={pressure.get('available_mb', 'unknown')}MB; "
                    f"memory_events={pressure.get('memory_events') or 'unavailable'}; "
                    f"memory_events_delta_since_cycle_start={_events_delta}; "
                    f"memory_stat_mb={pressure.get('memory_stat_mb') or 'unavailable'}; "
                    f"top_process_rss={process_memory_top()}." ,
                    flush=True,
                )
            except Exception as exc:  # noqa: BLE001 - diagnostics must never block the worker
                print("Worker cgroup memory diagnostic unavailable: error_type="
                      + type(exc).__name__ + ".", flush=True)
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
                    f"{AGENT_NAME} quota-limited; retry_in_seconds={wait_for}; "
                    "worker remains running.",
                    flush=True,
                )
            elif state_recovery_failed:
                state_recovery_delay = _state_recovery_backoff(state_recovery_delay)
                wait_for = state_recovery_delay
                print(
                    f"{AGENT_NAME} research memory unavailable; retry_in_seconds={wait_for}; "
                    "worker remains running; no state snapshot was overwritten.",
                    flush=True,
                )
            elif program_library_failed:
                program_library_delay = _program_library_backoff(program_library_delay)
                wait_for = program_library_delay
                print(
                    f"{AGENT_NAME} manual program library unavailable; "
                    f"retry_in_seconds={wait_for}; worker remains running; "
                    "no stale policy or scope was substituted.",
                    flush=True,
                )
            elif cycle_deferred:
                # Wake at the earliest retry/rate-limit deadline so due
                # research is not started minutes late by a fixed recheck;
                # without deadline information use the historical bound.
                wait_for = _deferred_wait_seconds(next_wakeup_seconds, interval)
                emit_log("research_cycle_recheck_scheduled", retry_in_seconds=wait_for)
            elif cycle_failed:
                wait_for = min(900, max(interval, 60 * (2 ** min(cycle_failure_count - 1, 4))))
                emit_log(
                    "research_cycle_retry_scheduled", consecutive_failures=cycle_failure_count,
                    retry_in_seconds=wait_for,
                )
            else:
                quota_delay = 0
                state_recovery_delay = 0
                program_library_delay = 0
                wait_for = interval
            # A short yield prevents a hot loop while keeping the continuous worker responsive.
            _mark_worker_progress()
            if sleep_fn is time.sleep:
                deadline = time.monotonic() + wait_for
                while not stop.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    _mark_worker_progress()
                    stop.wait(min(30.0, remaining))
            else:
                sleep_fn(wait_for)
    finally:
        heartbeat_stop.set()
        if heartbeat_thread.is_alive():
            heartbeat_thread.join(timeout=2)
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if worker_lock is not None:
            worker_lock.close()
    return 1 if cycle_failure_count else 0
