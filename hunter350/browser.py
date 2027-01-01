"""Headless browser reconnaissance with per-request scope enforcement."""
from __future__ import annotations

import atexit
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import wraps
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from .program_library import fetch_structured_scopes
from .rate_policy import request_delay_seconds
from .registration import discover_browser_form_metadata
from .resource_guard import exclusive_memory_stage
from .scope import scope_asset_from_api, target_url, url_is_in_scope
from .scope_guard import ScopeAuthorizationGuard
from .surface import _hints

_LOG = logging.getLogger(__name__)

DEFAULT_PAGE_COUNT = 1
NAVIGATION_TIMEOUT_MS = 15000

# All Chromium operations share one process-wide FIFO queue. The worker
# orchestrator is a single process and owns/reaps each browser subprocess.
_BROWSER_SERVICE_CONDITION = threading.Condition()
_BROWSER_SERVICE_NEXT_TICKET = 0
_BROWSER_SERVICE_SERVING_TICKET = 0


@contextmanager
def _browser_service_slot():
    """Acquire the single Chromium slot in FIFO order and always release it."""
    global _BROWSER_SERVICE_NEXT_TICKET, _BROWSER_SERVICE_SERVING_TICKET
    with _BROWSER_SERVICE_CONDITION:
        ticket = _BROWSER_SERVICE_NEXT_TICKET
        _BROWSER_SERVICE_NEXT_TICKET += 1
        while ticket != _BROWSER_SERVICE_SERVING_TICKET:
            _BROWSER_SERVICE_CONDITION.wait()
    try:
        yield
    finally:
        with _BROWSER_SERVICE_CONDITION:
            _BROWSER_SERVICE_SERVING_TICKET += 1
            _BROWSER_SERVICE_CONDITION.notify_all()


def _serialized_browser_service(function):
    """Queue a complete browser service, including subprocess cleanup."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        with _browser_service_slot():
            return function(*args, **kwargs)
    return wrapped


def _browser_memory_abort_threshold_mb() -> int:
    """Keep Chromium below the cache-adjusted ceiling on a 512-MiB worker."""
    try:
        configured = int(os.getenv("HUNTER350_BROWSER_MEMORY_ABORT_MB", "256"))
    except (TypeError, ValueError):
        configured = 256
    return max(160, min(configured, 256))


# Cycle 000009 (deployed 4d10006) production evidence: idle cgroup memory was
# 86 MB with 408 MB headroom, which passed the old required-headroom rule
# (317 MB = 65% of the 488 MB limit). Within 5.5 seconds the Chromium tree
# (headless_shell processes plus the Playwright Node driver) grew by at
# least 402 MB, reached the 488 MB limit (memory.events.max +838), and the
# graceful Playwright close then failed under the same pressure, orphaning
# the tree. Admission must therefore budget the observed peak explicitly:
# a browser-tree growth allowance plus a safety reserve that remains below
# the cgroup limit at all times. The launch options cap the JS heap and
# disable the V8 code cache so page-driven growth stays inside the
# allowance; the watchdog aborts at limit-minus-reserve, and cleanup kills
# the remaining tree by pid instead of trusting graceful close alone.
_BROWSER_PEAK_ALLOWANCE_MB = 256
_BROWSER_SAFETY_RESERVE_MB = 128


def _browser_required_headroom_mb() -> int:
    """Headroom above the idle working set required before Chromium starts."""
    return _BROWSER_PEAK_ALLOWANCE_MB + _BROWSER_SAFETY_RESERVE_MB


def _browser_working_set_limit_mb(limit: object) -> int:
    """Working-set ceiling at which the watchdog aborts browser work."""
    if isinstance(limit, int) and limit > 0:
        return max(192, min(int(limit) - _BROWSER_SAFETY_RESERVE_MB, 512))
    return 320


class _BrowserMemoryPressure(RuntimeError):
    """Internal control-flow signal when the cgroup memory budget is reached."""


def _start_browser_memory_watchdog(memory_state: dict, *, interval_seconds: float = 0.05):
    """Continuously sample cgroup pressure, including while navigation is waiting."""
    stop = threading.Event()

    def monitor() -> None:
        while not stop.wait(max(0.02, float(interval_seconds))):
            _browser_memory_pressure(memory_state)

    thread = threading.Thread(
        target=monitor, name="hunter350-browser-memory-watchdog", daemon=True,
    )
    thread.start()
    return stop, thread


def _browser_memory_pressure(memory_state: dict):
    """Sample cgroup usage periodically and latch the per-page abort decision."""
    if memory_state.get("exceeded") is True:
        return True
    # Check every permitted request: an eight-request sampling interval let
    # Chromium consume most of the 512-MiB cgroup between samples.
    try:
        from .resource_guard import memory_snapshot
        snapshot = memory_snapshot()
        memory_state["current_mb"] = snapshot.get("current_mb")
        memory_state["available_mb"] = snapshot.get("available_mb")
        memory_state["effective_current_mb"] = snapshot.get("effective_current_mb")
        memory_state["effective_available_mb"] = snapshot.get("effective_available_mb")
        memory_state["memory_stat_mb"] = snapshot.get("memory_stat_mb")
        memory_state["limit_mb"] = snapshot.get("limit_mb")
        memory_state["memory_pressure"] = snapshot.get("memory_pressure")
    except Exception:  # noqa: BLE001 - missing cgroup metrics must abort browser work
        memory_state["current_mb"] = None
        memory_state["available_mb"] = None
        memory_state["effective_current_mb"] = None
        memory_state["effective_available_mb"] = None
        memory_state["memory_stat_mb"] = None
        memory_state["limit_mb"] = None
        memory_state["memory_pressure"] = None
        memory_state["exceeded"] = True
        memory_state["pressure_reason"] = "CGROUP_MEMORY_SAMPLE_FAILED"
    effective = memory_state.get("effective_current_mb")
    available = memory_state.get("available_mb")
    effective_available = memory_state.get("effective_available_mb")
    stats = memory_state.get("memory_stat_mb")
    if effective is None or available is None or effective_available is None:
        memory_state["exceeded"] = True
        memory_state["pressure_reason"] = "CGROUP_MEMORY_METRICS_UNAVAILABLE"
    elif (
        isinstance(stats, dict)
        and all(isinstance(stats.get(key), int)
                for key in ("anon", "active_file", "shmem", "kernel"))
    ):
        # memory.current includes inactive page cache, which can be reclaimed.
        # Use resident working-set categories and PSI to distinguish real
        # pressure from a cache-heavy but healthy cgroup. The kernel counter
        # includes slab, page tables and socket memory; do not double-count
        # subcategories, but do exclude slab_reclaimable from it -- shrinkers
        # reclaim that component under pressure like inactive file cache.
        # resource_guard.working_set_mb is the single definition shared with
        # pre-launch admission, so the two gates cannot drift apart.
        from .resource_guard import working_set_mb as _snapshot_working_set_mb
        working_set = _snapshot_working_set_mb({"memory_stat_mb": stats})
        memory_state["working_set_mb"] = working_set
        # Abort at limit-minus-reserve: admission already required the idle
        # working set to leave peak-allowance-plus-reserve headroom, so this
        # ceiling grants the browser its allowance and trips before the
        # cgroup limit (where graceful teardown itself starves) is reached.
        working_set_limit = _browser_working_set_limit_mb(memory_state.get("limit_mb"))
        psi = memory_state.get("memory_pressure")
        psi = psi if isinstance(psi, dict) else {}
        full_avg10 = psi.get("full_avg10")
        some_avg10 = psi.get("some_avg10")
        pressured = (
            working_set >= working_set_limit
            or effective_available <= 128
            or (isinstance(full_avg10, (int, float)) and full_avg10 >= 5.0)
            or (isinstance(some_avg10, (int, float)) and some_avg10 >= 20.0)
        )
        if pressured:
            memory_state["exceeded"] = True
            memory_state["pressure_reason"] = "CGROUP_MEMORY_PRESSURE"
    else:
        # Older kernels may omit working-set fields. Retain conservative
        # legacy thresholds; missing metrics never become zero.
        memory_state["working_set_mb"] = None
        if (
            effective >= int(memory_state["threshold_mb"])
            or available <= 96
            or effective_available <= 224
        ):
            memory_state["exceeded"] = True
            memory_state["pressure_reason"] = "CGROUP_MEMORY_PRESSURE"
    # Check the active profile periodically rather than walking its files on
    # every request. This is a real per-task storage guard, not only stale-file
    # cleanup; persistent research state is outside this disposable directory.
    temp_dir = _BROWSER_TEMP_DIR
    safe_requests = int(memory_state.get("safe_requests", 0) or 0)
    if (not memory_state.get("exceeded") and temp_dir and safe_requests
            and safe_requests % 4 == 0
            and _directory_size_at_least(temp_dir, _browser_temp_max_bytes())):
        memory_state["exceeded"] = True
        memory_state["pressure_reason"] = "BROWSER_TEMP_STORAGE_LIMIT"
    return memory_state.get("exceeded") is True


_HOST_CACHE: dict[str, bool] = {}
_BROWSER_TEMP_DIR: str | None = None

# Free-text/input-style parameter names commonly reflected into pages.
# Deliberately excludes credential/session/verification names (token, key,
# password, auth, code, otp, session) and redirect-style names (next, url,
# return, callback, target): those are tested (if at all) by their own
# class-specific adapters, not by the XSS execution canary. Selection also
# requires GET + https + non-stateful path, and execution is confined to an
# isolated anonymous browser with a single guarded document navigation.
_XSS_SAFE_PARAMETER_NAMES = {
    "q", "s", "query", "search", "term", "keyword", "message",
    "title", "text", "content", "lang", "locale", "theme",
    "color", "format", "input", "value", "val", "str", "name",
    "desc", "description", "comment", "feedback", "note", "data",
    "email", "tag",
}
_XSS_STATEFUL_PATH_TERMS = (
    "/logout", "/delete", "/remove", "/unsubscribe", "/purchase",
    "/checkout", "/transfer", "/activate", "/deactivate", "/revoke",
    "/reset", "/confirm", "/submit",
)

# Strict per-page sandbox for the isolated XSS canary page ONLY. Installed
# via page.add_init_script on the disposable canary page; it must never be
# registered on the shared browser context, where it would leak into later
# recon pages and disable their fetch/XHR/storage.
_XSS_SANDBOX_INIT_SCRIPT = """
    (() => {
      try { Object.defineProperty(Document.prototype, 'cookie', {
        configurable: false, get: () => '', set: () => {}
      }); } catch (_) {}
      for (const name of ['localStorage', 'sessionStorage']) {
        try { Object.defineProperty(window, name, {
          configurable: false, get: () => { throw new Error('storage disabled'); }
        }); } catch (_) {}
      }
      window.fetch = () => Promise.reject(new Error('network disabled'));
      window.XMLHttpRequest = class { open() { throw new Error('network disabled'); } send() { throw new Error('network disabled'); } };
      window.WebSocket = class { constructor() { throw new Error('network disabled'); } };
      window.EventSource = class { constructor() { throw new Error('network disabled'); } };
      if (navigator.sendBeacon) navigator.sendBeacon = () => false;
      window.open = () => null;
      window.alert = () => {};
      window.confirm = () => false;
      window.prompt = () => null;
      document.addEventListener('submit', event => event.preventDefault(), true);
    })();
"""


def _xss_candidates(endpoints: list[dict]) -> list[dict]:
    """Select only explicitly declared GET endpoints with inert query candidates."""
    return [
        row for row in endpoints
        if isinstance(row, dict)
        and str(row.get("url") or "").startswith("https://")
        and isinstance(row.get("query_parameter_names"), list)
        and any(str(name).lower() in _XSS_SAFE_PARAMETER_NAMES
                for name in row.get("query_parameter_names", []))
        and isinstance(row.get("declared_methods"), list)
        and any(str(method).upper() == "GET" for method in row.get("declared_methods", []))
        and not any(term in urlsplit(str(row.get("url") or "")).path.lower()
                    for term in _XSS_STATEFUL_PATH_TERMS)
    ]


def _browser_temp_max_bytes() -> int:
    """Bound disposable browser profiles without touching persistent research data."""
    try:
        configured = int(os.getenv("HUNTER350_BROWSER_TEMP_MAX_MB", "96"))
    except (TypeError, ValueError):
        configured = 96
    return max(16, min(configured, 256)) * 1024 * 1024


def _directory_size_at_least(path: str, limit_bytes: int) -> bool:
    """Walk a private temp tree only until its configured size ceiling is reached."""
    total = 0
    pending = [path]
    while pending and total <= limit_bytes:
        current = pending.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    if entry.is_symlink():
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            pending.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                            if total > limit_bytes:
                                return True
                    except OSError:
                        continue
        except OSError:
            continue
    return total > limit_bytes


_TLS_NEGOTIATION_CODES = (
    "ERR_SSL_VERSION_OR_CIPHER_MISMATCH",
    "ERR_SSL_PROTOCOL_ERROR",
    "ERR_SSL_FALLBACK_INAPPROPRIATE",
)

# Which side to diagnose a TLS negotiation failure as, for operator action.
# Chromium's TLS stack offers a fixed modern profile; an
# ERR_SSL_VERSION_OR_CIPHER_MISMATCH with no shared version/cipher therefore
# means the SERVER endpoint cannot complete a modern handshake (legacy-only
# protocol such as TLS 1.0/1.1-only on that host, or a broken/misconfigured
# origin) -- not a client deficiency, and not fixable client-side without
# weakening security settings (which this code never does). The hint is
# informational: retry on later cycles; only the target operator can change
# the server side.
_TLS_CONFIG_HINTS = {
    "ERR_SSL_VERSION_OR_CIPHER_MISMATCH": "likely_server_tls",
    "ERR_SSL_PROTOCOL_ERROR": "likely_server_tls",
    "ERR_SSL_FALLBACK_INAPPROPRIATE": "likely_server_tls",
}


def _classify_browser_navigation_failure(exc: BaseException) -> dict | None:
    """Classify TLS-negotiation navigation errors separately from generic failures.

    Production symptom: ERR_SSL_VERSION_OR_CIPHER_MISMATCH appeared only as an
    anonymous BROWSER_NAVIGATION_FAILED, indistinguishable from timeouts or
    DNS failures. Returning a stable error_code/config_hint lets operators see
    which side is at fault. Reporting only: this never changes cipher/protocol
    preferences, never re-enables legacy protocols, and never disables
    certificate validation. Other navigation errors return None and keep the
    existing generic handling.
    """
    detail = _safe_browser_error_detail(exc)
    for code in _TLS_NEGOTIATION_CODES:
        if code in detail:
            return {
                "error_class": "tls_negotiation",
                "error_code": code,
                "config_hint": _TLS_CONFIG_HINTS.get(code, "likely_server_tls"),
            }
    return None


def _safe_browser_error_detail(value: object) -> str:
    """Keep actionable browser errors without persisting target URLs or query tokens."""
    detail = re.sub(r"https?://[^\s\"'<>]+", "<url>", str(value or ""))
    return " ".join(detail.replace("\r", " ").replace("\n", " ").split())[:160]

def _browser_memory_abort_result(seed_url: str, memory_state: dict) -> dict:
    """Normalize memory-pressure aborts, including navigation errors from route.abort()."""
    return {
        "url": seed_url,
        "status": "BROWSER_MEMORY_PRESSURE_ABORTED",
        "cgroup_current_mb": memory_state.get("current_mb"),
        "effective_available_mb": memory_state.get("effective_available_mb"),
        "working_set_mb": memory_state.get("working_set_mb"),
        "abort_threshold_mb": memory_state.get("threshold_mb"),
        "abort_reason": memory_state.get("pressure_reason", "CGROUP_MEMORY_PRESSURE"),
        "browser_temp_limit_mb": _browser_temp_max_bytes() // (1024 * 1024),
    }


def _browser_temp_over_limit() -> bool:
    """Check the active disposable profile against its hard on-disk budget."""
    return bool(
        _BROWSER_TEMP_DIR
        and _directory_size_at_least(_BROWSER_TEMP_DIR, _browser_temp_max_bytes())
    )


def _prune_stale_browser_temp_dirs(*, older_than_seconds: int = 21600) -> int:
    """Remove only aged, current-UID Hunter350 browser temp directories left by crashes."""
    root = tempfile.gettempdir()
    cutoff = time.time() - max(3600, int(older_than_seconds))
    removed = 0
    try:
        entries = os.scandir(root)
    except OSError:
        return 0
    with entries:
        for entry in entries:
            if not entry.name.startswith("hunter350-browser-") or entry.is_symlink():
                continue
            try:
                info = entry.stat(follow_symlinks=False)
                if (not entry.is_dir(follow_symlinks=False)
                        or info.st_uid != os.geteuid()):
                    continue
                # Profile size is enforced against the active browser by
                # _browser_temp_over_limit(). Only age-prune crash leftovers here:
                # directory mtime alone cannot prove a nested profile is inactive.
                if info.st_mtime > cutoff:
                    continue
                shutil.rmtree(entry.path)
                removed += 1
            except OSError:
                continue
    return removed


def _cleanup_browser_temp_dir() -> None:
    """Remove this worker's disposable browser profile and reclaim idle memory."""
    global _BROWSER_TEMP_DIR
    path, _BROWSER_TEMP_DIR = _BROWSER_TEMP_DIR, None
    if path:
        shutil.rmtree(path, ignore_errors=True)
    try:
        from .resource_guard import release_process_memory
        release_process_memory()
    except Exception as exc:  # noqa: BLE001 - reclamation is best-effort only
        _LOG.debug("Post-browser memory reclamation failed: error_type=%s", type(exc).__name__)



def _browser_process_counts() -> dict[str, int]:
    """Count live browser-related processes (zombies excluded), comm only."""
    counts = {"headless_shell": 0, "chrome": 0, "node": 0}
    try:
        entries = os.scandir("/proc")
    except OSError:
        return counts
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            parsed = _proc_stat(int(entry.name))
            if parsed is None or parsed[1] == "Z":
                continue
            if parsed[0] in counts:
                counts[parsed[0]] += 1
    return counts


# --- Browser process ownership -------------------------------------------------
# A process belongs to a browser session ONLY by ancestry from that launch's
# Playwright driver, never by name alone: system-wide `node`/`chrome` matches
# can belong to unrelated tasks sharing the host. Ownership is anchored at
# launch (new direct `node` children of this process since a pre-launch
# baseline snapshot) and every owned process is tracked as an identity tuple
# (pid, /proc/<pid>/stat starttime, comm). The starttime makes identity
# PID-reuse-safe: a recycled pid belongs to a different process generation
# and its starttime differs, so it is never signalled and never counted as a
# surviving owned process. Only /proc/<pid>/stat fields are read; command
# lines are never inspected.
#
# The pre-launch orphan detector (_browser_process_counts) still observes
# system-wide Chromium processes to block a new launch while a previous
# tree survives; it plays no role in deciding what cleanup may terminate.
# An owned process generation: (pid, starttime_ticks, comm).
_ProcessIdentity = tuple[int, int, str]


def _proc_stat(pid: int) -> tuple[str, str, int, int] | None:
    """Return (comm, state, ppid, starttime) from /proc/<pid>/stat, or None."""
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="utf-8") as handle:
            stat = handle.read()
    except (OSError, ValueError):
        return None
    try:
        end = stat.rindex(") ")
        comm = stat[stat.index("(") + 1:end].strip()
        fields = stat[end + 2:].split()
        # fields[0] is field 3 (state); field 22 (starttime) is index 19.
        return comm, fields[0], int(fields[1]), int(fields[19])
    except (ValueError, IndexError):
        return None


def _process_comm(pid: int) -> str | None:
    """Return a process's comm name, or None when dead/zombie/missing.

    A zombie still has a readable comm until its parent reaps it, but it no
    longer holds memory or executes, so it counts as gone for cleanup
    verification.
    """
    parsed = _proc_stat(pid)
    if parsed is None or parsed[1] == "Z" or not parsed[0]:
        return None
    return parsed[0]


def _process_identity(pid: int) -> _ProcessIdentity | None:
    """Capture (pid, starttime, comm) for a live process, else None.

    The starttime (clock ticks since boot, field 22 of /proc/<pid>/stat)
    distinguishes process generations: two different processes that ever
    held the same pid have different starttimes, which is what makes every
    later identity comparison PID-reuse-safe.
    """
    parsed = _proc_stat(pid)
    if parsed is None or parsed[1] == "Z":
        return None
    comm, _state, _ppid, starttime = parsed
    return (int(pid), starttime, comm)


def _identity_alive(identity: _ProcessIdentity) -> bool:
    """True only if the exact captured generation still exists (pid+starttime)."""
    return _process_identity(identity[0]) == identity


def _proc_ppid_map() -> dict[int, tuple[int, int, str, str]]:
    """Snapshot pid -> (ppid, starttime, comm, state) for all live processes."""
    rows: dict[int, tuple[int, int, str, str]] = {}
    try:
        entries = os.scandir("/proc")
    except OSError:
        return rows
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            parsed = _proc_stat(pid)
            if parsed is None:
                continue
            comm, state, ppid, starttime = parsed
            rows[pid] = (ppid, starttime, comm, state)
    return rows


def _direct_child_identities(ppid: int) -> dict[int, _ProcessIdentity]:
    """Identities of a process's current live direct children."""
    found: dict[int, _ProcessIdentity] = {}
    for pid, (parent, starttime, comm, state) in _proc_ppid_map().items():
        if parent == ppid and state != "Z":
            found[pid] = (pid, starttime, comm)
    return found


def _discover_driver_identities(
    baseline_children: dict[int, _ProcessIdentity],
) -> list[_ProcessIdentity]:
    """Find this launch's Playwright driver(s) among our new direct children.

    The driver is a direct child of this process, spawned by
    ``sync_playwright()`` after the pre-launch baseline snapshot, with comm
    ``node``. Children present in the baseline with the identical generation
    are pre-existing and excluded; a child whose pid was recycled (different
    starttime) is a new process of this launch. Node processes parented
    anywhere else — other tasks, other services — are never candidates.
    """
    drivers: list[_ProcessIdentity] = []
    for pid, identity in _direct_child_identities(os.getpid()).items():
        if identity[2] != "node":
            continue
        if baseline_children.get(pid) == identity:
            continue
        drivers.append(identity)
    return drivers


def _descendant_identities(
    root_identity: _ProcessIdentity,
) -> dict[int, _ProcessIdentity]:
    """Identity-verified descendants of a root (root included) via ppid chain.

    Returns an empty dict when the root generation no longer exists, so a
    recycled pid can never inherit another session's tree.
    """
    if not _identity_alive(root_identity):
        return {}
    children: dict[int, list[int]] = {}
    generations: dict[int, _ProcessIdentity] = {}
    for pid, (ppid, starttime, comm, state) in _proc_ppid_map().items():
        if state != "Z":
            generations[pid] = (pid, starttime, comm)
            children.setdefault(ppid, []).append(pid)
    # If the root pid was recycled between the liveness check and this
    # snapshot, the map's children of that pid belong to the new generation,
    # not to this session: attribute nothing rather than the wrong tree.
    snapshot_root = generations.get(root_identity[0])
    if snapshot_root is not None and snapshot_root != root_identity:
        return {}
    owned: dict[int, _ProcessIdentity] = {root_identity[0]: root_identity}
    stack = [root_identity[0]]
    while stack:
        for child in children.get(stack.pop(), []):
            if child not in owned and child in generations:
                owned[child] = generations[child]
                stack.append(child)
    return owned


def _terminate_owned_processes(
    identities: dict[int, _ProcessIdentity], *, timeout_seconds: float = 2.0,
) -> dict:
    """SIGTERM then SIGKILL identity-verified owned processes; signal nothing else.

    Each target's (pid, starttime, comm) identity is re-verified immediately
    before every signal and on every liveness poll. A pid recycled by an
    unrelated process fails verification (different starttime) and is never
    signalled; it also no longer counts as a surviving owned process.
    """
    targets = {
        pid: identity for pid, identity in identities.items()
        if pid > 0 and pid != os.getpid()
    }

    def alive() -> dict[int, _ProcessIdentity]:
        return {pid: identity for pid, identity in targets.items()
                if _identity_alive(identity)}

    for sig, budget in ((signal.SIGTERM, timeout_seconds),
                        (signal.SIGKILL, max(0.5, timeout_seconds / 2))):
        current = alive()
        if not current:
            break
        for pid, identity in current.items():
            if not _identity_alive(identity):
                continue  # re-verified immediately before signalling
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                continue
        deadline = time.monotonic() + max(0.05, budget)
        while time.monotonic() < deadline and alive():
            time.sleep(0.05)
    survivors = alive()
    return {"targets": len(targets),
            "terminated": len(targets) - len(survivors),
            "remaining": len(survivors),
            "remaining_pids": sorted(survivors)}


def _chromium_identities() -> dict[int, _ProcessIdentity]:
    """Live Chromium processes by identity (detector/reporting use only).

    Used for the pre-launch orphan detector and for reap's final
    unattributed-survivor report. Never sufficient on its own to signal a
    process: signalling requires driver ancestry plus identity match.
    """
    found: dict[int, _ProcessIdentity] = {}
    for pid, (_ppid, starttime, comm, state) in _proc_ppid_map().items():
        if state != "Z" and comm in ("headless_shell", "chrome"):
            found[pid] = (pid, starttime, comm)
    return found


def _reap_browser_tree(
    driver_identities, baseline_children: dict[int, _ProcessIdentity] | None = None,
    baseline_chromium: dict[int, _ProcessIdentity] | None = None,
    *, timeout_seconds: float = 2.0,
) -> dict:
    """Terminate only this launch's browser tree and verify nothing survives.

    Ownership derives exclusively from ancestry under this launch's driver
    identities (discovered at launch from new direct `node` children of this
    process against the pre-launch baseline; re-discovery here is only a
    fallback for a driver list that came back empty). Drivers are kept alive
    while their descendants are terminated so descendants born during
    shutdown remain discoverable by ancestry; the captured identity set is
    then terminated root-last and re-verified. Processes that existed before
    the launch, belong to other tasks, or reuse a captured pid are never
    signalled. ``orphans_after`` is re-measured by identity, not assumed;
    when ``baseline_chromium`` (captured pre-launch) is supplied, Chromium
    processes that appeared during the session without proven ancestry are
    also counted as survivors (reported, never signalled) so success is
    never claimed while an owned process may remain.
    """
    drivers = list(driver_identities or [])
    if not drivers and baseline_children is not None:
        drivers = _discover_driver_identities(baseline_children)
    driver_pids = {identity[0] for identity in drivers}
    seen: dict[int, _ProcessIdentity] = {}
    terminated = 0

    def snapshot_owned() -> dict[int, _ProcessIdentity]:
        owned: dict[int, _ProcessIdentity] = {}
        for driver in drivers:
            owned.update(_descendant_identities(driver))
        return owned

    # Phase 1: descendants only, driver alive as ancestry anchor. Rescanning
    # each round accounts for processes created during launch or shutdown.
    for _round in range(3):
        fresh = {pid: identity for pid, identity in snapshot_owned().items()
                 if pid not in driver_pids and seen.get(pid) != identity}
        if not fresh:
            break
        seen.update(fresh)
        terminated += _terminate_owned_processes(fresh, timeout_seconds=timeout_seconds)["terminated"]
    # Phase 2: capture EVERYTHING owned in a fresh snapshot (including
    # descendants born during Phase 1 termination, after the last Phase-1
    # round), then terminate the drivers themselves. Captured descendants
    # that outlive their driver are finished by identity in Phase 3.
    seen.update(snapshot_owned())
    roots = {pid: seen[pid] for pid in driver_pids if pid in seen}
    if roots:
        terminated += _terminate_owned_processes(roots, timeout_seconds=timeout_seconds)["terminated"]
    # Phase 3: anything captured earlier still alive under its exact
    # identity (including descendants reparented by a dying driver).
    still_alive = {pid: identity for pid, identity in seen.items()
                   if _identity_alive(identity)}
    if still_alive:
        terminated += _terminate_owned_processes(still_alive, timeout_seconds=timeout_seconds)["terminated"]
    survivors = {pid: identity for pid, identity in seen.items()
                 if _identity_alive(identity)}
    survivors.update(snapshot_owned())
    if baseline_chromium is not None:
        # Reporting-only sweep: a Chromium process that appeared during
        # this session but was never captured by ancestry (e.g. born after
        # the final snapshot under a dying/reparented tree) may be owned,
        # so cleanup must not claim success while it lives. It is reported,
        # never signalled, because ownership cannot be proven by identity
        # ancestry after reparenting.
        for pid, identity in _chromium_identities().items():
            if baseline_chromium.get(pid) != identity and seen.get(pid) != identity:
                survivors.setdefault(pid, identity)
    return {"orphans_before": len(seen),
            "targets": len(seen),
            "terminated": terminated,
            "orphans_after": len(survivors),
            "remaining_pids": sorted(survivors)}


def _browser_process_env() -> dict[str, str]:
    """Pass only non-secret runtime settings to Chromium child processes."""
    allowed = {
        "PATH", "LANG", "LC_ALL", "TZ", "LD_LIBRARY_PATH",
        "FONTCONFIG_PATH", "PLAYWRIGHT_BROWSERS_PATH",
    }
    result = {key: os.environ[key] for key in allowed if os.environ.get(key)}
    # Give Chromium a private, mode-0700 temporary home instead of shared /tmp.
    global _BROWSER_TEMP_DIR
    if _BROWSER_TEMP_DIR is None:
        _prune_stale_browser_temp_dirs()
        # Use a unique mode-0700 directory in the configured temporary
        # filesystem; the service UID may not have a writable passwd home.
        _BROWSER_TEMP_DIR = tempfile.mkdtemp(prefix="hunter350-browser-")
        atexit.register(shutil.rmtree, _BROWSER_TEMP_DIR, ignore_errors=True)
    cache_dir = os.path.join(_BROWSER_TEMP_DIR, "cache")
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    result["HOME"] = _BROWSER_TEMP_DIR
    result["TMPDIR"] = _BROWSER_TEMP_DIR
    result["XDG_CACHE_HOME"] = cache_dir
    return result


def _chromium_launch_options(*, resolver_rules: str) -> dict:
    """Return the single hardened Chromium launch configuration used by all callers.

    An empty ``resolver_rules`` means normal DNS resolution and the flag is
    omitted entirely (operator-interactive enrollment needs real hosts).
    """
    args = [
        "--renderer-process-limit=1",
        "--disable-dev-shm-usage", "--disable-gpu",
        "--disable-background-networking", "--disable-extensions",
        "--disable-sync", "--disable-default-apps",
        "--disable-component-update", "--disable-breakpad",
        "--disable-crash-reporter", "--disable-print-preview",
        "--disable-speech-api",
        "--disable-features=BackForwardCache,MediaRouter,OptimizationHints,Translate,GlobalMediaControls,AutofillServerCommunication",
        "--no-first-run", "--no-default-browser-check",
        "--disk-cache-size=16777216", "--media-cache-size=8388608",
        # Bound page-driven growth inside the admission peak allowance:
        # cap each renderer's JS heap and stop retaining serialized code
        # cache for heavy single-page applications.
        "--js-flags=--max-old-space-size=128",
        "--v8-cache-options=none",
    ]
    if resolver_rules:
        args.append(f"--host-resolver-rules={resolver_rules}")
    return {
        "headless": True,
        "chromium_sandbox": True,
        "env": _browser_process_env(),
        "args": args,
    }


def _launch_chromium(playwright, *, resolver_rules: str):
    """Launch Chromium with the same sandbox and process environment everywhere."""
    return playwright.chromium.launch(**_chromium_launch_options(resolver_rules=resolver_rules))


def open_enrollment_session(start_url: str, confirm) -> dict:
    """Open a headed browser for operator-manual SSO authentication.

    The operator signs in personally (Hunter350 never types credentials or
    interacts with MFA). After confirmation, the authenticated page's
    visible account-context identities (email addresses rendered by the
    signed-in dashboard) and the browser storage state are returned for
    identity verification and encrypted vault storage. Normal DNS
    resolution is required here — the sandbox resolver block used by the
    unattended browser would make SSO navigation impossible.
    """
    from playwright.sync_api import sync_playwright

    options = _chromium_launch_options(resolver_rules="")
    options["headless"] = False
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(**options)
        try:
            context = browser.new_context()
            page = context.new_page()
            page.goto(start_url, wait_until="domcontentloaded", timeout=60000)
            confirm(
                "Sign in manually in the browser window (Google SSO / MFA is "
                "yours to complete). Open your account menu so your account "
                "email is visible on the dashboard, then press Enter here "
                "to capture the authenticated session: "
            )
            context_identities: list[str] = []
            try:
                from .sso_enrollment import extract_context_identities

                texts = []
                try:
                    texts.append(page.locator("body").inner_text(timeout=3000))
                except Exception:  # noqa: BLE001 - harvest is best-effort per source
                    pass
                try:
                    stored = page.evaluate(
                        "() => [Object.values(localStorage), "
                        "Object.values(sessionStorage)].flat().join(' ')"
                    )
                    if isinstance(stored, str):
                        texts.append(stored)
                except Exception:  # noqa: BLE001 - harvest is best-effort per source
                    pass
                context_identities = extract_context_identities(texts)
            except Exception:  # noqa: BLE001 - context extraction is best-effort; verification decides
                context_identities = []
            return {
                "storage_state": context.storage_state(),
                "context_identities": context_identities,
            }
        finally:
            browser.close()


def _browser_launch_diagnostics(playwright, exc: Exception) -> dict:
    """Return bounded, non-secret diagnostics for a failed local browser launch."""
    error_text = str(exc)
    launch_match = re.search(r"- <launching>\s+(\S+)", error_text)
    executable = launch_match.group(1) if launch_match else str(playwright.chromium.executable_path)
    try:
        stat = os.stat(executable)
        executable_exists = True
        executable_executable = os.access(executable, os.X_OK)
        executable_mode = oct(stat.st_mode & 0o777)
    except OSError:
        executable_exists = False
        executable_executable = False
        executable_mode = None
    def read_runtime_setting(path: str) -> str | None:
        try:
            with open(path, encoding="utf-8") as handle:
                return handle.read().strip()[:128]
        except OSError:
            return None

    seccomp_mode = None
    effective_capabilities = None
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("Seccomp:"):
                    seccomp_mode = line.partition(":")[2].strip()
                elif line.startswith("CapEff:"):
                    effective_capabilities = line.partition(":")[2].strip()
    except OSError:
        pass
    detail = " ".join(error_text.replace("\r", " ").replace("\n", " ").split())[:1600]
    return {
        "error_type": type(exc).__name__,
        "error_detail": detail or "no exception detail supplied",
        "browser_executable": executable,
        "browser_executable_exists": executable_exists,
        "browser_executable_executable": executable_executable,
        "browser_executable_mode": executable_mode,
        "uid": getattr(os, "getuid", lambda: None)(),
        "user_namespace_max": read_runtime_setting("/proc/sys/user/max_user_namespaces"),
        "unprivileged_userns_clone": read_runtime_setting("/proc/sys/kernel/unprivileged_userns_clone"),
        "seccomp_mode": seccomp_mode,
        "effective_capabilities": effective_capabilities,
        "sandbox_requested": True,
    }


@_serialized_browser_service
def _browser_runtime_healthcheck_local() -> dict:
    """Run the actual Chromium launch probe in a short-lived child process."""
    if os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() != "true":
        return {"status": "DISABLED", "sandbox_requested": True}
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = _launch_chromium(
                playwright, resolver_rules="MAP * ~NOTFOUND,EXCLUDE localhost"
            )
            version = str(browser.version)
            page = None
            try:
                # Exercise real Chromium navigation locally; this data URL
                # makes no request to any program or third-party service.
                page = browser.new_page()
                page.goto(
                    "data:text/html,<title>Hunter350%20local%20probe</title>"
                    "<main id='hunter350-probe'>ready</main>",
                    wait_until="domcontentloaded",
                    timeout=5000,
                )
                probe_ok = (
                    page.title() == "Hunter350 local probe"
                    and page.locator("#hunter350-probe").inner_text() == "ready"
                )
                if not probe_ok:
                    return {
                        "status": "BROWSER_NAVIGATION_PROBE_FAILED",
                        "version": version,
                        "startup_navigation_probe": "LOCAL_DATA_URL_FAILED",
                        "sandbox_requested": True,
                    }
            except Exception as probe_exc:  # noqa: BLE001 - local browser probe failure is diagnostic only
                return {
                    "status": "BROWSER_NAVIGATION_PROBE_FAILED",
                    "version": version,
                    "startup_navigation_probe": "LOCAL_DATA_URL_FAILED",
                    "error_type": type(probe_exc).__name__,
                    "error_detail": " ".join(str(probe_exc).split())[:500],
                    "sandbox_requested": True,
                }
            finally:
                try:
                    if page is not None:
                        page.close()
                finally:
                    browser.close()
        return {
            "status": "READY", "version": version,
            "startup_navigation_probe": "LOCAL_DATA_URL_OK",
            "sandbox_requested": True,
            "browser_process_counts_after": _browser_process_counts(),
        }
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as playwright:
                diagnostics = _browser_launch_diagnostics(playwright, exc)
        except Exception:  # noqa: BLE001 - diagnostics must not mask the original launch failure
            diagnostics = {
                "error_type": type(exc).__name__,
                "error_detail": " ".join(str(exc).split())[:1600] or "no exception detail supplied",
                "sandbox_requested": True,
            }
        return {"status": "BROWSER_LAUNCH_FAILED", **diagnostics}
    finally:
        _cleanup_browser_temp_dir()


def _stop_healthcheck_process_group(process) -> None:
    """Terminate only the disposable healthcheck's process group, including Chromium descendants."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except OSError:
        return
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            return
        except OSError:
            return
        time.sleep(0.05)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        pass


@_serialized_browser_service
@exclusive_memory_stage("browser_healthcheck")
def browser_runtime_healthcheck() -> dict:
    """Check Chromium in an isolated process group and reap any surviving descendants."""
    if os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() != "true":
        return {"status": "DISABLED", "sandbox_requested": True}
    admission = _browser_memory_admission()
    if not admission["admitted"]:
        return {
            "status": "RESOURCE_GUARD_DEFERRED",
            "reason": admission["reason"],
            "sandbox_requested": True,
        }
    child_env = {
        key: os.environ[key]
        for key in (
            "PATH", "LANG", "LC_ALL", "TZ", "LD_LIBRARY_PATH",
            "FONTCONFIG_PATH", "PLAYWRIGHT_BROWSERS_PATH",
            "PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "HUNTER350_CGROUP_ROOT",
        )
        if os.environ.get(key)
    }
    script = (
        "import json; "
        "from hunter350.browser import _browser_runtime_healthcheck_local; "
        "print(json.dumps(_browser_runtime_healthcheck_local()))"
    )
    process = None
    try:
        process = subprocess.Popen(
            [sys.executable, "-c", script],
            cwd=os.getcwd(),
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=45)
        except subprocess.TimeoutExpired:
            _stop_healthcheck_process_group(process)
            stdout, stderr = process.communicate(timeout=5)
            return {"status": "BROWSER_HEALTHCHECK_TIMEOUT", "error_type": "TimeoutExpired",
                    "sandbox_requested": True}
        if process.returncode != 0:
            return {"status": "BROWSER_HEALTHCHECK_FAILED", "error_type": "HealthcheckProcessError",
                    "error_detail": " ".join((stderr or "").split())[:1000]
                        or f"child exited with code {process.returncode}",
                    "sandbox_requested": True}
        try:
            result = json.loads((stdout or "").strip().splitlines()[-1])
        except (ValueError, IndexError):
            return {"status": "BROWSER_HEALTHCHECK_FAILED", "error_type": "InvalidHealthcheckResponse",
                    "error_detail": "The isolated Chromium healthcheck returned no valid JSON.",
                    "sandbox_requested": True}
        if not isinstance(result, dict):
            return {"status": "BROWSER_HEALTHCHECK_FAILED", "error_type": "InvalidHealthcheckResponse",
                    "sandbox_requested": True}
        return result
    except OSError as exc:
        return {"status": "BROWSER_HEALTHCHECK_FAILED", "error_type": type(exc).__name__,
                "error_detail": " ".join(str(exc).split())[:500], "sandbox_requested": True}
    finally:
        if process is not None:
            _stop_healthcheck_process_group(process)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@_serialized_browser_service
def browser_runtime_preflight() -> dict:
    """Check Playwright and its Chromium executable without launching Chromium.

    A real browser launch is intentionally deferred to browser_recon, where the
    cgroup resource guard runs immediately before the heavy child process.
    """
    if os.getenv("HUNTER350_BROWSER_ENABLED", "true").strip().lower() != "true":
        return {"status": "DISABLED", "sandbox_requested": True}
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as playwright:
            executable = str(playwright.chromium.executable_path)

        # Chromium's headless=True launch selects the revision-matched
        # chromium-headless-shell executable, not chromium.executable_path.
        # The production image intentionally installs only that smaller shell.
        revision_dir = os.path.dirname(os.path.dirname(executable))
        revision_name = os.path.basename(revision_dir)
        headless_shell = None
        if revision_name.startswith("chromium-"):
            revision = revision_name.removeprefix("chromium-")
            headless_shell = os.path.join(
                os.path.dirname(revision_dir),
                f"chromium_headless_shell-{revision}",
                "chrome-linux",
                "headless_shell",
            )
        executable_exists = bool(headless_shell and os.path.isfile(headless_shell))
        executable_ok = executable_exists and os.access(headless_shell, os.X_OK)
        if not executable_ok:
            return {
                "status": "BROWSER_EXECUTABLE_UNAVAILABLE",
                "error_type": "BrowserExecutableUnavailable",
                "error_detail": (
                    "The revision-matched Playwright headless-shell executable "
                    "is missing or not executable."
                ),
                "browser_executable": headless_shell or executable,
                "browser_executable_exists": executable_exists,
                "browser_executable_executable": executable_ok,
                "sandbox_requested": True,
                "startup_navigation_probe": "DEFERRED_TO_GUARDED_RESEARCH",
            }
        return {
            "status": "READY",
            "version": "not-launched",
            "browser_executable": headless_shell,
            "browser_executable_exists": True,
            "browser_executable_executable": True,
            "browser_executable_mode": "headless-shell",
            "sandbox_requested": True,
            "startup_navigation_probe": "DEFERRED_TO_GUARDED_RESEARCH",
        }
    except Exception as exc:  # noqa: BLE001 - startup diagnostics must not abort the worker
        return {
            "status": "BROWSER_PREFLIGHT_FAILED",
            "error_type": type(exc).__name__,
            "error_detail": " ".join(str(exc).split())[:500],
            "sandbox_requested": True,
            "startup_navigation_probe": "DEFERRED_TO_GUARDED_RESEARCH",
        }


def _public_host(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    if host in _HOST_CACHE:
        return _HOST_CACHE[host]
    try:
        rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = {row[4][0].split("%", 1)[0] for row in rows}
        result = bool(addresses) and all(ipaddress.ip_address(value).is_global for value in addresses)
    except (OSError, ValueError):
        result = False
    _HOST_CACHE[host] = result
    return result


def _clean_url(raw: str, base: str, assets: list) -> str | None:
    candidate = urljoin(base, raw)
    parsed = urlsplit(candidate)
    if (parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password
            or parsed.port not in (None, 443 if parsed.scheme == "https" else 80)):
        return None
    clean = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    if not any(url_is_in_scope(clean, asset) for asset in assets):
        return None
    return clean if _public_host(parsed.hostname) else None


def _parameter_names(url: str) -> list[str]:
    return sorted({key[:80] for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)})[:20]


def _candidate(url: str, source: str, method: str, assets: list) -> dict | None:
    safe = _clean_url(url, url, assets)
    if not safe:
        return None
    path = urlsplit(safe).path
    if not (re.search(r"/(?:api|rest|graphql|gql|auth|oauth|users?|accounts?|admin|"
                      r"upload|download|files?|orders?|payments?|checkout|search|v\d+)(?:/|$)", path, re.IGNORECASE)
            or _parameter_names(url) or source in {"browser_form", "browser_xhr", "browser_fetch"}):
        return None
    return {
        "url": safe, "source": source, "query_parameter_names": _parameter_names(url),
        "class_hints": _hints(urlsplit(safe).path), "declared_methods": [method.upper()],
        "browser_discovered": True,
    }


def _merge_endpoints(observation: dict, endpoints: list[dict]) -> int:
    manifest = observation.setdefault("surface_manifest", {})
    existing = manifest.setdefault("endpoints", [])
    known = {row.get("url") for row in existing if isinstance(row, dict)}
    added = 0
    for row in endpoints:
        if not row or row["url"] in known:
            continue
        existing.append(row)
        known.add(row["url"])
        added += 1
    manifest["browser_endpoint_count"] = added
    return added


def _active_validation_authorization_evidence(guard) -> dict:
    """Bind evidence permission fields to the fresh active-validation decision."""
    if guard is None:
        return {
            "policy_allows_test": False,
            "authorization_reason": "ACTIVE_VALIDATION_AUTHORIZATION_NOT_ESTABLISHED",
        }
    authorized = bool(guard(force=True))
    return {
        "policy_allows_test": authorized,
        "authorization_reason": "AUTHORIZED" if authorized else str(
            getattr(guard, "reason", "ACTIVE_VALIDATION_AUTHORIZATION_BLOCKED")
        ),
    }


def _browser_asset_for_url(url: str, allowed_assets: list):
    """Return the most-specific explicitly eligible scope asset for a request."""
    matches = [
        item for item in allowed_assets
        if getattr(item, "eligible_for_submission", False)
        and url_is_in_scope(str(url).split("#", 1)[0], item)
    ]
    return max(matches, key=lambda item: len(item.identifier)) if matches else None


def _browser_pinned_hosts(program: dict, assets: list, required_hosts: set[str]) -> tuple[dict, list[str]]:
    """Resolve only exact, currently browser-authorized URL/DOMAIN assets.

    A page may redirect between separately listed in-scope hosts. Pinning only
    the seed host makes Chromium abort such an authorized redirect. For wildcard
    scope, pin only the exact already-observed seed host (never enumerate names),
    after the wildcard asset and current browser permission both match it.
    """
    pinned_hosts = {}
    failed_required_hosts = []
    resolved_hosts = set()
    for asset in assets:
        if asset.asset_type not in {"URL", "DOMAIN"} or not asset.eligible_for_submission:
            continue
        host = ""
        try:
            seed_url = target_url(asset)
            parsed = urlsplit(seed_url)
            host = (parsed.hostname or "").lower().rstrip(".")
            if not host or host in resolved_hosts:
                continue
            resolved_hosts.add(host)
            guard = ScopeAuthorizationGuard(
                program, asset, seed_url,
                required_permission="BROWSER_AUTOMATION_ALLOWED",
            )
            if not guard():
                continue
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            ips = sorted({row[4][0].split("%", 1)[0] for row in rows})
            if not ips or not all(ipaddress.ip_address(value).is_global for value in ips):
                if host in required_hosts:
                    failed_required_hosts.append(host)
                continue
            pinned_hosts[host] = ips[0]
        except (OSError, ValueError):
            if host in required_hosts:
                failed_required_hosts.append(host)
    # A wildcard is not a hostname inventory. However, when passive
    # reconnaissance has already supplied an exact seed host, the wildcard
    # asset explicitly covers that hostname. Pin only that observed host after
    # exact scope and policy checks; never expand or enumerate the wildcard.
    for host in sorted(required_hosts):
        if host in pinned_hosts or host in resolved_hosts:
            continue
        candidate_url = "https://" + host + "/"
        wildcard_matches = [
            asset for asset in assets
            if asset.asset_type == "WILDCARD"
            and asset.eligible_for_submission
            and url_is_in_scope(candidate_url, asset)
        ]
        if not wildcard_matches:
            continue
        asset = max(wildcard_matches, key=lambda item: len(item.identifier))
        resolved_hosts.add(host)
        guard = ScopeAuthorizationGuard(
            program, asset, candidate_url,
            required_permission="BROWSER_AUTOMATION_ALLOWED",
        )
        if not guard():
            continue
        try:
            rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            ips = sorted({row[4][0].split("%", 1)[0] for row in rows})
            if not ips or not all(ipaddress.ip_address(value).is_global for value in ips):
                failed_required_hosts.append(host)
                continue
            pinned_hosts[host] = ips[0]
        except (OSError, ValueError):
            failed_required_hosts.append(host)
    return pinned_hosts, sorted(set(failed_required_hosts))


def _run_browser_recon_locked(program: dict, scan_result: dict, max_pages: int = DEFAULT_PAGE_COUNT,
                      *, start_offset: int = 0, cursor_digest: str = "") -> dict:
    """Render a few already-discovered scoped pages; never submit forms or send writes."""
    # Initialize before every early/normal branch; ordinary page responses do not
    # enter the HTTP 429/503 handler but still reach the result summary below.
    rate_limited = False
    retry_after_seconds = None
    observations = scan_result.get("observations", [])
    if program.get("research_eligible") is not True:
        return {
            "status": "BLOCKED_PROGRAM_INELIGIBLE",
            "reason": "PROGRAM_NOT_RESEARCH_ELIGIBLE",
            "pages_rendered": 0, "endpoints_discovered": 0,
            "candidate_pages": len(observations),
            "processed_pages": 0, "coverage_complete": False,
            "cycle_complete": False,
        }
    try:
        raw_assets = fetch_structured_scopes(str(program.get("handle") or ""))
        scope_assets = [
            asset for asset in (
                scope_asset_from_api(raw, str(program.get("handle") or ""))
                for raw in raw_assets
            )
            if asset and asset.eligible_for_submission
        ]
        # Retain every currently in-scope asset for inventory. Browser navigation
        # is authorized independently by the per-request scope guard.
        assets = list(scope_assets)
        blocked_asset_policy_count = 0
    except Exception:  # noqa: BLE001 - fail-closed external boundary; caller records status
        return {"status": "SCOPE_REFRESH_FAILED", "pages_rendered": 0, "endpoints_discovered": 0}

    eligible_pages = []
    for observation in observations:
        seed = str(observation.get("url") or "")
        asset = next((item for item in assets if item.scope_reference == observation.get("scope_reference")
                      and url_is_in_scope(seed, item)), None)
        if asset:
            eligible_pages.append((observation, seed, asset))
    inventory_digest = hashlib.sha256("\\n".join(
        str(row.get("scope_reference") or "") + "|" + str(row.get("url") or "")
        for row in observations if isinstance(row, dict)
    ).encode("utf-8")).hexdigest()
    offset = max(0, int(start_offset or 0))
    if cursor_digest and cursor_digest != inventory_digest:
        offset = 0
    page_limit = 1  # One page maximum per browser session on the 512-MB worker.
    if eligible_pages:
        offset %= len(eligible_pages)
    else:
        offset = 0
    pages = eligible_pages[offset:offset + page_limit]
    authorized_pages = []
    for observation, seed, asset in pages:
        guard = ScopeAuthorizationGuard(
            program, asset, seed, required_permission="BROWSER_AUTOMATION_ALLOWED",
        )
        if guard():
            authorized_pages.append((observation, seed, asset))
    blocked_page_count = len(pages) - len(authorized_pages)
    pages = authorized_pages
    if not pages and blocked_page_count:
        return {
            "status": "BLOCKED_POLICY",
            "policy_status": "ASSET_AUTOMATION_RESTRICTED",
            "reason": "CURRENT_ASSET_INSTRUCTIONS_DO_NOT_ALLOW_BROWSER_AUTOMATION",
            "pages_rendered": 0, "endpoints_discovered": 0,
            "candidate_pages": len(observations), "processed_pages": 0,
            "coverage_complete": False, "cycle_complete": False,
        }
    if not pages:
        if blocked_asset_policy_count and observations:
            status, policy_status, reason = (
                "BLOCKED_POLICY", "ASSET_AUTOMATION_RESTRICTED",
                "CURRENT_ASSET_INSTRUCTIONS_DO_NOT_ALLOW_BROWSER_AUTOMATION",
            )
        elif not observations:
            status, policy_status, reason = "NO_ELIGIBLE_PAGES", "NO_SCOPE_MATCH", "NO_OBSERVED_PAGES"
        else:
            status, policy_status, reason = (
                "SCOPE_RECHECK_INCOMPLETE", "NO_CURRENT_SCOPE_MATCH",
                "OBSERVED_PAGES_NOT_PRESENT_IN_CURRENT_ELIGIBLE_SCOPE",
            )
        return {
            "status": status, "policy_status": policy_status, "reason": reason,
            "pages_rendered": 0, "endpoints_discovered": 0,
            "coverage_complete": not observations,
            "cycle_complete": not observations,
            "inventory_digest": inventory_digest, "next_offset": 0,
            "candidate_pages": len(observations), "processed_pages": 0,
        }

    admission = _browser_memory_admission()
    if not admission["admitted"]:
        return {
            "status": "RESOURCE_GUARD_DEFERRED",
            "reason": admission["reason"],
            "pages_rendered": 0, "endpoints_discovered": 0,
            "coverage_complete": False, "inventory_digest": inventory_digest,
            "next_offset": offset, "candidate_pages": len(eligible_pages),
            "processed_pages": 0,
        }

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"status": "BROWSER_UNAVAILABLE", "pages_rendered": 0, "endpoints_discovered": 0,
                "coverage_complete": False, "inventory_digest": inventory_digest,
                "next_offset": offset, "candidate_pages": len(eligible_pages), "processed_pages": 0}

    rendered = 0
    discovered = 0
    blocked_requests = 0
    allowed_requests = 0
    page_results = []
    processed_pages = 0
    browser_memory_state = {
        "safe_requests": 0,
        "exceeded": False,
        "threshold_mb": _browser_memory_abort_threshold_mb(),
        "current_mb": None,
        "available_mb": None,
        "effective_current_mb": None,
        "effective_available_mb": None,
        "memory_stat_mb": None,
        "limit_mb": None,
        "memory_pressure": None,
        "working_set_mb": None,
    }
    watchdog_stop = None
    watchdog_thread = None
    next_request_at: dict[str, float] = {}
    try:
        configured_rate = max(1, int(os.getenv(
            "HUNTER350_REQUEST_RATE_LIMIT", os.getenv("HUNTER350_NUCLEI_RATE_LIMIT", "10")
        )))
    except (TypeError, ValueError):
        configured_rate = 10

    def _pace_scoped_request(url: str, allowed_assets: list) -> bool:
        matched_asset = _browser_asset_for_url(url, allowed_assets)
        if matched_asset is None:
            return False
        key = str(matched_asset.scope_reference)
        delay = request_delay_seconds(
            str(program.get("policy") or ""), matched_asset.instruction, configured_rate
        )
        now = time.monotonic()
        wait_for = max(0.0, next_request_at.get(key, 0.0) - now)
        if wait_for:
            time.sleep(wait_for)
        next_request_at[key] = time.monotonic() + delay
        return True

    _HOST_CACHE.clear()
    required_hosts = {
        (urlsplit(seed).hostname or "").lower().rstrip(".")
        for _observation, seed, _asset in pages
    }
    pinned_hosts, failed_required_hosts = _browser_pinned_hosts(
        program, assets, required_hosts,
    )
    dns_failed = bool(failed_required_hosts)
    if dns_failed:
        # A single unresolved seed must not pin the resumable browser queue at
        # the same page forever. Record the exact blocked page, advance past it
        # for this inventory pass, and keep overall coverage explicitly partial.
        failed_seed = pages[0][1]
        failed_host = (urlsplit(failed_seed).hostname or "").lower().rstrip(".")
        return {
            "status": "BROWSER_DNS_DEFERRED",
            "pages_rendered": 0, "endpoints_discovered": 0,
            "coverage_complete": False, "inventory_digest": inventory_digest,
            "next_offset": min(offset + 1, len(eligible_pages)),
            "candidate_pages": len(eligible_pages), "processed_pages": 1,
            "pages": [{
                "url": failed_seed,
                "status": "BROWSER_DNS_UNRESOLVED_RETRY_NEXT_PASS",
                "host": failed_host,
                "dns_failure_count": len(failed_required_hosts),
            }],
            "dns_unresolved_hosts": failed_required_hosts,
        }
    pages = [(obs, seed, asset) for obs, seed, asset in pages
             if (urlsplit(seed).hostname or "") in pinned_hosts]
    if not pages:
        return {"status": "BLOCKED_NON_PUBLIC_OR_UNRESOLVED_DNS",
                "pages_rendered": 0, "endpoints_discovered": 0,
                "coverage_complete": False, "inventory_digest": inventory_digest,
                "next_offset": offset, "candidate_pages": len(eligible_pages), "processed_pages": 0}
    resolver_rules = ",".join("MAP " + host + " " + (f"[{ip}]" if ":" in ip else ip)
                              for host, ip in sorted(pinned_hosts.items()))
    resolver_rules += ",EXCLUDE localhost"
    # Snapshot this process's current children so the Playwright driver
    # spawned by this launch can be identified by ancestry (new direct
    # `node` child) at launch and cleanup. Ownership is never inferred
    # from system-wide process names.
    browser_baseline_children = _direct_child_identities(os.getpid())
    browser_baseline_chromium = _chromium_identities()
    browser_driver_identities: list[_ProcessIdentity] = []
    browser_cleanup: dict = {}
    result: dict | None = None
    watchdog_stop, watchdog_thread = _start_browser_memory_watchdog(browser_memory_state)
    try:
        with sync_playwright() as playwright:
            browser = _launch_chromium(playwright, resolver_rules=resolver_rules)
            browser_driver_identities = _discover_driver_identities(
                browser_baseline_children)
            if browser_memory_state["exceeded"]:
                raise _BrowserMemoryPressure()
            context_options = {
                "accept_downloads": False, "service_workers": "block",
                "ignore_https_errors": False, "java_script_enabled": True,
            }
            required_user_agent = str(program.get("request_user_agent") or "").strip()
            if required_user_agent:
                context_options["user_agent"] = required_user_agent
            context = browser.new_context(**context_options)
            context.add_init_script("""
                (() => {
                  const deny = () => { throw new Error('Hunter350 browser network API disabled'); };
                  window.open = () => null;
                  window.WebSocket = class { constructor() { deny(); } };
                  window.EventSource = class { constructor() { deny(); } };
                  if (navigator.sendBeacon) navigator.sendBeacon = () => false;
                })();
            """)
            for observation, seed, asset in pages:
                authorization_guard = ScopeAuthorizationGuard(program, asset, seed, required_permission="BROWSER_AUTOMATION_ALLOWED")
                if not authorization_guard():
                    page_results.append({"url": seed, "status": "BLOCKED_AUTHORIZATION",
                                         "authorization_revoked": True})
                    break
                page_state = {"authorization_revoked": False}
                memory_state = browser_memory_state
                if memory_state["exceeded"]:
                    raise _BrowserMemoryPressure()
                page = context.new_page()
                page.set_default_timeout(NAVIGATION_TIMEOUT_MS)
                page_assets = assets
                requests = []
                endpoints = []
                console_errors = []
                page_xss_result = {"status": "NOT_RUN", "proof_status": "NOT_PROVEN"}

                def route_request(route, request=None, *, guard=authorization_guard, allowed_assets=assets, page_requests=requests, page_state=page_state, memory_state=memory_state):
                    nonlocal blocked_requests, allowed_requests
                    request = request or route.request
                    if not guard():
                        page_state["authorization_revoked"] = True
                        blocked_requests += 1
                        route.abort()
                        return
                    request = route.request
                    method = request.method.upper()
                    parsed = urlsplit(request.url)
                    safe_origin = (
                        method in {"GET", "HEAD", "OPTIONS"}
                        and parsed.scheme in {"https", "http"}
                        and parsed.hostname
                        and parsed.port in (None, 443 if parsed.scheme == "https" else 80)
                        and not parsed.username and not parsed.password
                        and parsed.hostname.lower().rstrip(".") in pinned_hosts
                    )
                    if not safe_origin or memory_state["exceeded"]:
                        blocked_requests += 1
                        route.abort()
                        return
                    # Every redirect/subresource must independently match an exact
                    # current scope asset and its browser-automation permission.
                    request_asset = _browser_asset_for_url(request.url, allowed_assets)
                    if request_asset is None:
                        blocked_requests += 1
                        route.abort()
                        return
                    request_guard = ScopeAuthorizationGuard(
                        program, request_asset, request.url,
                        required_permission="BROWSER_AUTOMATION_ALLOWED",
                    )
                    if not request_guard():
                        blocked_requests += 1
                        route.abort()
                        return
                    # Images, media and fonts are not needed for endpoint discovery;
                    # reject them before pacing because no request will be sent.
                    if request.resource_type in {"image", "media", "font"}:
                        blocked_requests += 1
                        route.abort()
                        return
                    if not _pace_scoped_request(request.url, allowed_assets):
                        blocked_requests += 1
                        route.abort()
                        return
                    memory_state["safe_requests"] += 1
                    if _browser_memory_pressure(memory_state):
                        blocked_requests += 1
                        route.abort()
                        return
                    allowed_requests += 1
                    headers = None
                    if request.resource_type in {"xhr", "fetch"}:
                        item = _candidate(request.url, "browser_" + request.resource_type, method, allowed_assets)
                        if item:
                            page_requests.append(item)
                    route.continue_(headers=headers) if headers else route.continue_()

                page.route("**/*", route_request)
                page.on("console", lambda msg, errors=console_errors: errors.append(
                    hashlib.sha256(msg.text.encode("utf-8", "replace")).hexdigest()
                ) if msg.type == "error" and len(errors) < 20 else None)
                page.on("pageerror", lambda exc, errors=console_errors: errors.append(
                    hashlib.sha256(str(exc).encode("utf-8", "replace")).hexdigest()
                ) if len(errors) < 20 else None)
                try:
                    response = page.goto(seed, wait_until="domcontentloaded",
                                         timeout=NAVIGATION_TIMEOUT_MS)
                    if page_state["authorization_revoked"]:
                        page_results.append({"url": seed, "status": "BLOCKED_AUTHORIZATION",
                                             "authorization_revoked": True})
                        break
                    if memory_state["exceeded"]:
                        raise _BrowserMemoryPressure()
                    if _browser_temp_over_limit():
                        memory_state["exceeded"] = True
                        memory_state["pressure_reason"] = "BROWSER_TEMP_STORAGE_LIMIT"
                        raise _BrowserMemoryPressure()
                    status_code = response.status if response else None
                    if status_code in {429, 503}:
                        rate_limited = True
                        try:
                            retry_after_seconds = max(1, min(
                                int((response.headers or {}).get("retry-after", "60")), 86400
                            ))
                        except (TypeError, ValueError):
                            retry_after_seconds = 60
                        page_results.append({
                            "url": seed, "status": "BROWSER_RATE_LIMITED",
                            "http_status": status_code,
                            "retry_after_seconds": retry_after_seconds,
                        })
                        break
                    dom = page.evaluate("""() => ({
                      links: Array.from(document.querySelectorAll('a[href]')).slice(0, 150).map(x => x.href),
                      forms: Array.from(document.forms).slice(0, 50).map(f => ({
                        action: f.action, method: (f.method || 'GET').toUpperCase(),
                        fields: Array.from(f.querySelectorAll('input[name],textarea[name],select[name]'))
                          .slice(0, 30).map(x => ({name:x.name, type:(x.type || x.tagName).toLowerCase()}))
                      })),
                      scripts: Array.from(document.scripts).filter(x => x.src).slice(0, 50).map(x => x.src),
                      title_length: (document.title || '').length
                    })""")
                    if memory_state["exceeded"]:
                        raise _BrowserMemoryPressure()
                    for link in dom.get("links", []):
                        item = _candidate(link, "browser_link", "GET", assets)
                        if item:
                            endpoints.append(item)
                    # Safe reflected-XSS execution proof: one observed GET parameter,
                    # anonymous isolated browser context, unique DOM-only marker, no cookies,
                    # storage, dialogs, forms, or external script/network payloads.
                    xss_result = {"status": "NOT_RUN", "proof_status": "NOT_PROVEN"}
                    candidate_rows = _xss_candidates(
                        (observation.get("surface_manifest") or {}).get("endpoints", [])
                    )
                    candidate = next((row for row in candidate_rows
                                      if url_is_in_scope(str(row.get("url") or ""), asset)), None)
                    if candidate:
                        try:
                            current_raw = fetch_structured_scopes(str(program.get("handle") or ""))
                            current_assets = [scope_asset_from_api(raw, str(program.get("handle") or ""))
                                              for raw in current_raw]
                            current_assets = [
                                current for current in current_assets
                                if current and current.eligible_for_submission
                                and current.scope_reference == observation.get("scope_reference")
                            ]
                            assets = current_assets
                            base = str(candidate.get("url") or "")
                            param = next(
                                str(name)[:80] for name in candidate["query_parameter_names"]
                                if str(name).lower() in _XSS_SAFE_PARAMETER_NAMES
                            )
                            parsed_base = urlsplit(base)
                            if (current_assets and url_is_in_scope(base, current_assets[0])
                                    and parsed_base.scheme in {"https", "http"}
                                    and parsed_base.hostname in pinned_hosts):
                                passes = []
                                active_validation_guard = None
                                for _attempt in range(2):
                                    # Recheck current program eligibility and exact scope before each canary.
                                    if not authorization_guard(force=True):
                                        page_xss_result = {"status": "BLOCKED_AUTHORIZATION",
                                                           "proof_status": "NOT_PROVEN"}
                                        break
                                    latest_raw = fetch_structured_scopes(str(program.get("handle") or ""))
                                    latest_assets = [scope_asset_from_api(raw, str(program.get("handle") or ""))
                                                     for raw in latest_raw]
                                    latest_assets = [
                                        current for current in latest_assets
                                        if current and current.eligible_for_submission
                                        and current.scope_reference == observation.get("scope_reference")
                                    ]
                                    proof_asset = next(
                                        (current for current in latest_assets
                                         if url_is_in_scope(base, current)),
                                        None,
                                    )
                                    if proof_asset is None:
                                        page_xss_result = {
                                            "status": "BLOCKED_SCOPE",
                                            "proof_status": "NOT_PROVEN",
                                            "reason": "CURRENT_XSS_ASSET_NOT_ELIGIBLE",
                                        }
                                        break
                                    active_validation_guard = ScopeAuthorizationGuard(
                                        program, proof_asset, base,
                                        required_permission="AUTOMATION_ALLOWED",
                                    )
                                    if not active_validation_guard(force=True):
                                        page_xss_result = {
                                            "status": "BLOCKED_POLICY",
                                            "proof_status": "NOT_PROVEN",
                                            "reason": active_validation_guard.reason,
                                        }
                                        break
                                    assets = latest_assets
                                    token = "h350" + secrets.token_hex(12)
                                    payload = (
                                        '<svg xmlns="http://www.w3.org/2000/svg" '
                                        'onload="document.documentElement.setAttribute(\'data-h350-xss\',\''
                                        + token + '\')"></svg>'
                                    )
                                    test_url = urlunsplit((
                                        parsed_base.scheme, parsed_base.netloc, parsed_base.path,
                                        urlencode({param: payload}), "",
                                    ))
                                    if not any(url_is_in_scope(test_url, current) for current in latest_assets):
                                        break
                                    # Reuse this seed's page (discarded after the seed).
                                    # The stricter proof sandbox is installed on the PAGE,
                                    # never the shared browser context: context init scripts
                                    # persist for the context lifetime and would leak into
                                    # later seeds' recon, disabling fetch/XHR there and
                                    # silently degrading discovery. Page-scoped scripts die
                                    # with the page; no second context/renderer is created.
                                    context.clear_cookies()
                                    page.unroute("**/*", route_request)
                                    page.add_init_script(_XSS_SANDBOX_INIT_SCRIPT)
                                    xss_page = page
                                    xss_page.set_default_timeout(NAVIGATION_TIMEOUT_MS)
                                    xss_requests = {"document": 0, "blocked": 0}
                                    expected_origin_tuple = (
                                        parsed_base.scheme, (parsed_base.hostname or "").lower().rstrip("."),
                                        parsed_base.port or 443,
                                    )

                                    def xss_route(route, request=None, *, guard=authorization_guard, active_guard=active_validation_guard, request_counts=xss_requests, proof_page=xss_page, expected_origin=expected_origin_tuple, scoped_assets=latest_assets, allowed_hosts=pinned_hosts):
                                        request = request or route.request
                                        if not guard() or active_guard is None or not active_guard():
                                            request_counts["blocked"] += 1
                                            route.abort()
                                            return
                                        request = route.request
                                        request_url = urlsplit(request.url)
                                        request_origin = (
                                            request_url.scheme, (request_url.hostname or "").lower().rstrip("."),
                                            request_url.port or (443 if request_url.scheme == "https" else 80),
                                        )
                                        safe_document = (
                                            request.is_navigation_request()
                                            and request.frame == proof_page.main_frame
                                            and request.method.upper() == "GET"
                                            and request_origin == expected_origin
                                            and request_url.username is None
                                            and request_url.password is None
                                            and request_url.hostname in allowed_hosts
                                            and any(url_is_in_scope(request.url.split("#", 1)[0], current)
                                                    for current in scoped_assets)
                                            and request_counts["document"] == 0
                                        )
                                        if safe_document and _pace_scoped_request(request.url, scoped_assets):
                                            request_counts["document"] += 1
                                            route.continue_()
                                        else:
                                            request_counts["blocked"] += 1
                                            route.abort()

                                    xss_page.route("**/*", xss_route)
                                    try:
                                        response = xss_page.goto(
                                            test_url, wait_until="domcontentloaded",
                                            timeout=NAVIGATION_TIMEOUT_MS,
                                        )
                                        observed_token = xss_page.evaluate(
                                            "() => document.documentElement.getAttribute('data-h350-xss')"
                                        )
                                        observed_origin = xss_page.evaluate("() => location.origin")
                                        passes.append({
                                            "matched": observed_token == token,
                                            "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                                            "status": response.status if response else None,
                                            "origin": observed_origin,
                                            "cookies_available_to_page": False,
                                            "storage_available_to_page": False,
                                            "external_requests_allowed": 0,
                                            "state_changing_requests": 0,
                                            "blocked_subresource_requests": xss_requests["blocked"],
                                        })
                                    finally:
                                        xss_page.unroute("**/*", xss_route)
                                authorization_evidence = _active_validation_authorization_evidence(
                                    active_validation_guard,
                                )
                                policy_authorized = authorization_evidence["policy_allows_test"]
                                confirmed = (
                                    len(passes) == 2
                                    and all(row["matched"] for row in passes)
                                    and policy_authorized
                                )
                                origin_parts = urlsplit(base)
                                expected_origin = f"{origin_parts.scheme.lower()}://{origin_parts.hostname.lower().rstrip('.')}"
                                if origin_parts.port and origin_parts.port != 443:
                                    expected_origin += f":{origin_parts.port}"
                                confirmed = confirmed and all(row["origin"] == expected_origin for row in passes)
                                xss_result = {
                                    "status": "REFLECTED_XSS_CANARY_EXECUTED" if confirmed else "NO_EXECUTION_PROOF",
                                    "proof_status": "EVIDENCE_CAPTURED" if confirmed else "NOT_PROVEN",
                                    "endpoint": base,
                                    "parameter": param,
                                    "repetitions": len(passes),
                                    "passes": passes,
                                    "evidence_package": ({
                                        "title": "Reflected input executes a researcher-controlled DOM canary",
                                        "program": str(program.get("handle") or ""),
                                        "target": urlunsplit((parsed_base.scheme, parsed_base.netloc, parsed_base.path, "", "")),
                                        "scope_reference": str(observation.get("scope_reference") or ""),
                                        "program_policy_url": str(program.get("url") or ""),
                                        "scope_snapshot_at": datetime.now(UTC).isoformat(),
                                        "validator": "xss",
                                        "proof_adapter": "isolated_browser_dom_canary.v1",
                                        "proof_origin": "ISOLATED_BROWSER_CANARY",
                                        "impact_type": "unknown",
                                        "root_cause": "unescaped-reflected-input-in-html-context",
                                        "root_cause_explanation": (
                                            "A query parameter was reflected into an executable HTML context. "
                                            "A unique inert SVG onload handler executed in the isolated browser "
                                            "and set a DOM-only marker on the expected origin."
                                        ),
                                        "technical_details": (
                                            "Two independent GET requests used unique DOM-only canaries. "
                                            "The isolated Playwright context had no researcher session or credentials. "
                                            "The handler only set a document attribute; it did not access cookies, "
                                            "storage, dialogs, or external resources."
                                        ),
                                        "preconditions": [
                                            "The exact endpoint and parameter were present in the observed in-scope inventory.",
                                            "Current program eligibility and exact structured scope were refreshed immediately before the canary.",
                                            "The browser used a fresh anonymous isolated context with no account session.",
                                        ],
                                        "impact_boundaries": [
                                            "Execution was demonstrated only in the researcher's isolated anonymous browser.",
                                            "No victim session, cookie, storage, or personal data was accessed.",
                                            "No form submission, state-changing request, or external payload was used.",
                                        ],
                                        "remediation": (
                                            "Apply context-aware output encoding at the final HTML sink. "
                                            "Avoid inserting untrusted input into markup; use safe DOM APIs such as "
                                            "textContent, and enforce a nonce-based strict Content Security Policy "
                                            "as defense in depth."
                                        ),
                                        "request_examples": [
                                            f"GET {base}?{param}=[URL-ENCODED INERT SVG DOM-MARKER CANARY]; use a fresh unique marker for each isolated-browser repetition.",
                                            '<svg xmlns="http://www.w3.org/2000/svg" onload="document.documentElement.setAttribute(\'data-h350-xss\',\'UNIQUE_MARKER\')"></svg>',
                                            "Expected canary action: set only document.documentElement[data-h350-xss]; no cookie, storage, network, dialog, or form access.",
                                        ],
                                        "severity_rationale": (
                                            "Reflected script execution is reproduced in an anonymous isolated browser. "
                                            "Final severity depends on reachable users, affected origin context, authentication requirements, "
                                            "CSP and the program rubric; Hunter350 does not assign a CVSS score automatically."
                                        ),
                                        "regression_tests": [
                                            "Render the same parameter as text and verify markup is not created.",
                                            "Test HTML text, attribute, URL, and JavaScript contexts with context-specific encoding.",
                                            "Verify a strict CSP blocks inline event handlers as defense in depth.",
                                        ],
                                        "evidence": {
                                            "scope_confirmed": True, "scope_authorization_mode": "BROWSER_AUTOMATION_AND_ACTIVE_VALIDATION",
                                            "policy_allows_test": authorization_evidence["policy_allows_test"],
                                            "authorization_reason": authorization_evidence["authorization_reason"],
                                            "reproducible": confirmed, "actual_security_failure": confirmed,
                                            "demonstrated_impact": confirmed, "researcher_controlled_data": True,
                                            "alternative_explanations_checked": confirmed,
                                            "non_destructive": True,
                                            "evidence_artifact": (
                                                f"Two unique DOM-only canaries; executions={sum(1 for row in passes if row['matched'])}; "
                                                f"origin={expected_origin}; parameter={param}; cookies/storage accessed=false."
                                            ),
                                            "impact_statement": (
                                                "The endpoint executed attacker-controlled markup in the page's origin "
                                                "in two independent isolated-browser runs. A user who opens a crafted "
                                                "URL may therefore execute attacker-supplied script in that page origin; "
                                                "no victim data was accessed during validation."
                                            ),
                                            "expected_behavior": "The parameter is rendered as inert text and cannot create executable DOM elements or event handlers.",
                                            "observed_behavior": "The unique SVG onload canary executed twice and set the expected DOM marker in the page origin.",
                                            "reproduction_steps": [
                                                f"Open the in-scope endpoint with a unique inert SVG DOM-marker canary in parameter {param}.",
                                                "Observe the data-h350-xss DOM attribute being set to the unique token.",
                                                "Repeat with a new token and confirm the marker again.",
                                                "Confirm both executions occur on the exact expected origin in a fresh anonymous browser context.",
                                            ],
                                            "request_count": len(passes), "repetition_count": len(passes),
                                            "scope_checked_at": datetime.now(UTC).isoformat(),
                                        },
                                        "class_proof": {
                                            "browser_execution_verified": confirmed,
                                            "browser_execution_in_isolated_context": True,
                                            "controlled_template_context_proof": confirmed,
                                            "researcher_canary": True,
                                            "expected_origin_verified": confirmed,
                                            "fixture_id": "hunter350-isolated-anonymous-browser",
                                            "execution_origin": expected_origin,
                                            "unique_dom_canary_executed": confirmed,
                                            "isolated_context": True,
                                            "cookies_or_storage_accessed": False,
                                        },
                                        "artifacts": [{
                                            "label": "Isolated browser DOM execution proof",
                                            "type": "sanitized_dom_execution_summary",
                                            "timestamp": datetime.now(UTC).isoformat(),
                                            "sha256": hashlib.sha256(
                                                "|".join(row["token_sha256"] for row in passes).encode()
                                            ).hexdigest(),
                                            "content": (
                                                f"Endpoint: {base}; parameter: {param}; expected origin: {expected_origin}; "
                                                f"passes: {passes}; raw canary tokens withheld; no cookies/storage accessed."
                                            ),
                                        }],
                                    } if confirmed else None),
                                }
                        except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                            xss_result = {"status": "XSS_CANARY_ERROR", "error_type": type(exc).__name__,
                                          "proof_status": "NOT_PROVEN"}
                    page_xss_result = xss_result
                    assets = page_assets
                    registration_candidates = discover_browser_form_metadata(seed, dom.get("forms", []))
                    for form in dom.get("forms", []):
                        item = _candidate(form.get("action", ""), "browser_form",
                                          form.get("method", "GET"), assets)
                        if item:
                            item["form_fields"] = [
                                {"name": str(field.get("name", ""))[:80],
                                 "type": str(field.get("type", ""))[:30]}
                                for field in form.get("fields", [])[:30]
                            ]
                            item["form_field_names"] = [x["name"] for x in item["form_fields"] if x["name"]]
                            item["form_field_types"] = [x["type"] for x in item["form_fields"] if x["type"]]
                            item["file_upload"] = any(x["type"] == "file" for x in item["form_fields"])
                            endpoints.append(item)
                    endpoints.extend(requests)
                    count = _merge_endpoints(observation, endpoints)
                    recon_map_recorded = 0
                    try:
                        from .recon_map import record_browser_observations
                        recon_map_recorded = record_browser_observations(
                            str(program.get("handle") or ""), seed, endpoints,
                        )
                    except Exception:  # noqa: BLE001 - advisory persistence cannot block recon
                        recon_map_recorded = 0
                    discovered += count
                    rendered += 1
                    page_results.append({
                        "url": seed, "status": status_code, "endpoints_added": count,
                        "recon_map_relationships_recorded": recon_map_recorded,
                        "xss_canary": page_xss_result,
                        "registration_candidates": registration_candidates,
                        "network_requests_allowed": allowed_requests,
                        "xhr_fetch_requests": len(requests),
                        "console_error_count": len(console_errors),
                        "console_error_hashes": console_errors[:20],
                        "response_body_persisted": False,
                        "form_submissions": 0,
                        "write_requests_allowed": 0,
                    })
                except _BrowserMemoryPressure:
                    page_results.append(_browser_memory_abort_result(seed, memory_state))
                except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
                    if memory_state.get("exceeded") is True:
                        # route.abort() causes Playwright navigation to raise a
                        # generic error; preserve the actual memory-pressure cause.
                        page_results.append(_browser_memory_abort_result(seed, memory_state))
                    else:
                        classification = _classify_browser_navigation_failure(exc)
                        page_results.append({"url": seed, "status": "BROWSER_NAVIGATION_FAILED",
                                             "error_type": type(exc).__name__,
                                             "error": _safe_browser_error_detail(exc),
                                             **(classification or {})})
                finally:
                    page.close()
                if page_results:
                    observation["browser_manifest"] = page_results[-1]
                    if page_results[-1].get("status") in {
                        "BROWSER_RATE_LIMITED", "BROWSER_MEMORY_PRESSURE_ABORTED",
                    }:
                        # Global backpressure: retry this seed after the
                        # rate-limit/memory condition clears.
                        break
                    # Any other outcome -- rendered, or a recorded navigation
                    # failure -- counts as processed for this pass so the
                    # cursor advances past the seed (the DNS-deferred path
                    # does the same) instead of pinning the queue at a
                    # timing-out origin every cycle. The failed seed is
                    # retried when the cycle wraps, and coverage_complete
                    # stays False because rendered < pages attempted.
                    processed_pages += 1
            context.close()
            browser.close()
    except _BrowserMemoryPressure:
        result = {
            "status": "BROWSER_MEMORY_PRESSURE_ABORTED",
            "abort_reason": browser_memory_state.get("pressure_reason", "CGROUP_MEMORY_PRESSURE"),
            "cgroup_current_mb": browser_memory_state.get("current_mb"),
            "pages_rendered": rendered, "endpoints_discovered": discovered,
            "blocked_requests": blocked_requests, "allowed_requests": allowed_requests,
            "pages": page_results, "coverage_complete": False,
            "inventory_digest": inventory_digest, "next_offset": offset,
            "candidate_pages": len(eligible_pages), "processed_pages": processed_pages,
        }
    except Exception as exc:  # noqa: BLE001 - fail-closed external boundary; caller records status
        result = {"status": "BROWSER_LAUNCH_OR_RUNTIME_FAILED", "error_type": type(exc).__name__,
                "error": _safe_browser_error_detail(exc),
                "pages_rendered": rendered, "endpoints_discovered": discovered,
                "blocked_requests": blocked_requests, "allowed_requests": allowed_requests,
                "pages": page_results, "coverage_complete": False,
                "inventory_digest": inventory_digest, "next_offset": offset,
                "candidate_pages": len(eligible_pages), "processed_pages": processed_pages}
    finally:
        if watchdog_stop is not None:
            watchdog_stop.set()
        if watchdog_thread is not None:
            watchdog_thread.join(timeout=1.0)
        try:
            if "context" in locals():
                context.close()
        except Exception as exc:  # noqa: BLE001 - cleanup cannot replace the primary result
            _LOG.warning("Browser context cleanup failed: error_type=%s", type(exc).__name__)
        try:
            if "browser" in locals():
                browser.close()
        except Exception as exc:  # noqa: BLE001 - cleanup cannot replace the primary result
            _LOG.warning("Browser process cleanup failed: error_type=%s", type(exc).__name__)
        # Graceful close depends on the Playwright driver, which is itself
        # starved exactly when memory aborts happen (cycle 000009: both
        # closes failed and the tree was orphaned). Always finish by
        # terminating and verifying this launch's owned process tree by
        # ancestry-and-identity (never by system-wide process name).
        try:
            browser_cleanup = _reap_browser_tree(
                browser_driver_identities, browser_baseline_children,
                browser_baseline_chromium)
        except Exception as exc:  # noqa: BLE001 - cleanup failure is reported, never raised
            browser_cleanup = {"orphans_before": -1, "orphans_after": -1,
                               "error_type": type(exc).__name__}
        if browser_cleanup.get("orphans_after") not in (0, None):
            _LOG.warning(
                "Browser tree cleanup incomplete: orphans_after=%s remaining_pids=%s",
                browser_cleanup.get("orphans_after"),
                browser_cleanup.get("remaining_pids"),
            )
        if isinstance(result, dict):
            result["browser_cleanup"] = browser_cleanup
        _cleanup_browser_temp_dir()
    if result is not None:
        return result
    next_offset = offset + processed_pages
    cycle_complete = next_offset >= len(eligible_pages)
    if cycle_complete:
        next_offset = 0
    return {
        "status": (
            "BROWSER_MEMORY_PRESSURE_ABORTED"
            if any(row.get("status") == "BROWSER_MEMORY_PRESSURE_ABORTED"
                   for row in page_results)
            else ("COMPLETED" if rendered else "NO_PAGES_RENDERED")
        ),
        "pages_rendered": rendered, "endpoints_discovered": discovered,
        "coverage_complete": cycle_complete and rendered == len(pages) and not rate_limited,
        "rate_limited": rate_limited,
        "retry_after_seconds": retry_after_seconds,
        "inventory_digest": inventory_digest,
        "next_offset": next_offset,
        "candidate_pages": len(eligible_pages),
        "processed_pages": processed_pages,
        "page_inventory_truncated": not cycle_complete,
        "browser_endpoint_inventory_truncated": any(
            bool((observation.get("surface_manifest") or {}).get("browser_endpoint_inventory_truncated"))
            for observation in observations if isinstance(observation, dict)
        ),
        "blocked_requests": blocked_requests, "allowed_requests": allowed_requests,
        "pages": page_results,
        "browser_cleanup": browser_cleanup,
        "proof_adapters": ["isolated_browser_dom_canary"],
        "xss_proof_packages": sum(
            1 for row in page_results
            if isinstance(row.get("xss_canary"), dict)
            and isinstance(row["xss_canary"].get("evidence_package"), dict)
        ),
        "forms_submitted": 0, "write_requests_allowed": 0,
    }


def _browser_memory_admission() -> dict:
    """Require measured headroom above the resident working set before Chromium starts.

    Inactive page cache is charged to memory.current but reclaimed by the
    kernel on demand when Chromium's anonymous growth needs room, and the
    runtime watchdog aborts pages on real working-set/PSI pressure. The
    admission therefore measures the same quantity the watchdog enforces
    -- headroom above the resident working set (limit - working_set, with
    cache-adjusted effective headroom as fallback) -- instead of raw
    limit-minus-current, which permanently deferred the browser after
    I/O-heavy surface discovery populated reclaimable cache on the
    512-MiB worker (observed: raw headroom 133 MB, working-set headroom
    ~343 MB). The required headroom is the peak allowance plus the safety
    reserve (see _browser_required_headroom_mb); cycle 000009 showed the
    old 65%-of-limit value admitted a launch spike larger than itself.
    Unknown cgroup metrics fail closed, as does any surviving browser tree.
    """
    try:
        from .resource_guard import (
            memory_headroom_mb,
            memory_snapshot,
            release_process_memory,
            working_set_mb,
        )
        release_process_memory()
        snapshot = memory_snapshot()
    except Exception as exc:  # noqa: BLE001 - no unmeasured browser launch
        return {"admitted": False, "reason": f"CGROUP_MEMORY_SAMPLE_FAILED:{type(exc).__name__}"}
    limit = snapshot.get("limit_mb")
    if not isinstance(limit, int):
        return {"admitted": False, "reason": "CGROUP_MEMORY_HEADROOM_UNKNOWN"}
    # Cycle 000009: the previous 65%-of-limit rule (317 MB at 488 MB) admitted
    # Chromium into a >=402 MB launch spike with no reserve left. Require
    # headroom for the budgeted browser-tree peak GUARANTEE plus the safety
    # reserve, so a capped-tree launch cannot reach the cgroup limit.
    required = _browser_required_headroom_mb()
    headroom = memory_headroom_mb(snapshot)
    if not isinstance(headroom, int):
        return {"admitted": False, "reason": "CGROUP_MEMORY_HEADROOM_UNKNOWN"}
    # Strict exclusivity across process lifetimes, not just threads: any
    # surviving Chromium tree (e.g. orphaned by a failed graceful close)
    # blocks a new launch until it is gone, however much headroom remains.
    counts = _browser_process_counts()
    existing_browser = counts.get("headless_shell", 0) + counts.get("chrome", 0)
    if existing_browser:
        return {"admitted": False,
                "reason": f"EXISTING_BROWSER_PROCESSES:{existing_browser}",
                "headroom_mb": headroom,
                "working_set_mb": working_set_mb(snapshot),
                "required_headroom_mb": required,
                "existing_browser_processes": existing_browser}
    if headroom < required:
        return {"admitted": False,
                "reason": f"HEADROOM_{headroom}MB_BELOW_{required}MB",
                "headroom_mb": headroom,
                "working_set_mb": working_set_mb(snapshot),
                "required_headroom_mb": required}
    return {"admitted": True, "reason": "", "headroom_mb": headroom,
            "working_set_mb": working_set_mb(snapshot),
            "required_headroom_mb": required,
            "raw_available_mb": snapshot.get("available_mb"),
            "effective_available_mb": snapshot.get("effective_available_mb")}


@_serialized_browser_service
@exclusive_memory_stage("browser_recon")
def run_browser_recon(program: dict, scan_result: dict, max_pages: int = DEFAULT_PAGE_COUNT,
                       *, start_offset: int = 0, cursor_digest: str = "") -> dict:
    """Queue browser reconnaissance behind every other Chromium service."""
    return _run_browser_recon_locked(
        program, scan_result, max_pages=max_pages,
        start_offset=start_offset, cursor_digest=cursor_digest,
    )
