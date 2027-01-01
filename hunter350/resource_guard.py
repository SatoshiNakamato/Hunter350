"""Container resource guard for heavy research stages on small workers.

Northflank workers can run on 0.2 vCPU / 512 MB. Headless Chromium and Nuclei
are the heavy stages; when the container is already near its memory ceiling or
its CPU quota, starting another heavy stage risks an OOM kill that discards the
whole cycle. This guard samples the cgroup (v2) memory/CPU usage and, above the
configured ceilings, defers the heavy stage for a cooldown instead of launching
it. Everything else in the research cycle (AI triage, fixture validation,
queued work, fair scheduling) continues; deferred heavy stages simply run in a
later cycle once pressure drops. All thresholds are operator-tunable and
setting a ceiling to 0 disables that check.
"""
from __future__ import annotations

import ctypes
import gc
import os
import threading
import time
from contextlib import contextmanager
from functools import wraps


def _cgroup_root() -> str:
    return os.getenv("HUNTER350_CGROUP_ROOT", "/sys/fs/cgroup").strip() or "/sys/fs/cgroup"


def _read_int_file(path: str) -> int | None:
    try:
        with open(path, encoding="utf-8") as handle:
            raw = handle.read().strip()
    except OSError:
        return None
    if raw in {"", "max"}:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def _meminfo_available_mb() -> int | None:
    try:
        with open("/proc/meminfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    return max(0, int(parts[1])) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def _memory_stat(root: str) -> dict[str, int]:
    """Read byte counters from cgroup-v2 memory.stat without assuming every key exists."""
    values: dict[str, int] = {}
    try:
        with open(f"{root}/memory.stat", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) == 2 and parts[0] in {
                    "anon", "file", "kernel", "slab", "shmem", "sock",
                    "pagetables", "active_file", "inactive_file", "slab_reclaimable",
                }:
                    try:
                        values[parts[0]] = max(0, int(parts[1]))
                    except ValueError:
                        continue
    except OSError:
        pass
    return values


def _memory_events(root: str) -> dict[str, int]:
    """Read cgroup-v2 pressure/OOM counters for post-restart diagnosis."""
    values: dict[str, int] = {}
    try:
        with open(f"{root}/memory.events", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) == 2 and parts[0] in {
                    "high", "max", "oom", "oom_kill", "oom_group_kill",
                }:
                    try:
                        values[parts[0]] = max(0, int(parts[1]))
                    except ValueError:
                        continue
    except OSError:
        pass
    return values


def _memory_pressure(root: str) -> dict[str, float]:
    """Read cgroup-v2 PSI averages; missing metrics remain unknown, not zero."""
    values: dict[str, float] = {}
    try:
        with open(f"{root}/memory.pressure", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if not parts or parts[0] not in {"some", "full"}:
                    continue
                for field in parts[1:]:
                    key, separator, raw = field.partition("=")
                    if separator and key == "avg10":
                        try:
                            values[f"{parts[0]}_avg10"] = max(0.0, float(raw))
                        except ValueError:
                            continue
    except OSError:
        pass
    return values


def memory_snapshot() -> dict:
    """Raw and conservatively reclaimability-adjusted cgroup-v2 memory in MB."""
    root = _cgroup_root()
    current = _read_int_file(f"{root}/memory.current")
    limit = _read_int_file(f"{root}/memory.max")
    stats = _memory_stat(root)
    # cgroup v2 reports tmpfs/shared memory in both file-related counters.
    # It is not ordinary page cache and must never be credited as reclaimable.
    inactive_file = stats.get("inactive_file", 0)
    shmem = stats.get("shmem", 0)
    reclaimable_file = max(0, inactive_file - shmem)
    reclaimable_bytes = reclaimable_file + stats.get("slab_reclaimable", 0)
    # Credit only 75% of genuinely inactive page cache and reclaimable slab.
    # Keep the remaining quarter as a reserve; anon, active file and shmem
    # remain fully charged in the effective estimate.
    reclaimable_credit = reclaimable_bytes * 3 // 4
    effective_current = max(0, current - reclaimable_credit) if current is not None else None
    # Resident working set: pages the kernel cannot reclaim without evicting
    # live data (anonymous memory, active file cache, shared memory, and the
    # non-reclaimable part of kernel memory). This is the same definition the
    # browser watchdog enforces at runtime.
    # Inactive file cache is deliberately excluded, and so is reclaimable
    # slab: cgroup v2 reports slab_reclaimable as a component of the "kernel"
    # counter (kernel >= slab >= slab_reclaimable), and shrinkers reclaim it
    # under pressure just like inactive file cache. Charging the whole kernel
    # counter here would count reclaimable slab as resident -- contradicting
    # the effective estimate above, which credits 75% of it -- and could
    # defer heavy stages over memory the kernel can drop on demand.
    # slab_unreclaimable and the rest of kernel memory (stacks, page tables,
    # sockets) stay charged; when slab_reclaimable is absent the whole kernel
    # counter is charged (conservative fallback for older kernels).
    working_set = None
    if all(key in stats for key in ("anon", "active_file", "shmem", "kernel")):
        kernel_resident = max(
            0, stats["kernel"] - max(0, stats.get("slab_reclaimable", 0))
        )
        working_set = (
            stats["anon"] + stats["active_file"] + stats["shmem"] + kernel_resident
        ) // (1024 * 1024)
    memory_peak = _read_int_file(f"{root}/memory.peak")
    snapshot: dict = {
        "current_mb": current // (1024 * 1024) if current is not None else None,
        "limit_mb": limit // (1024 * 1024) if limit is not None else None,
        "available_mb": None,
        "reclaimable_mb": reclaimable_bytes // (1024 * 1024),
        "memory_stat_mb": {
            key: value // (1024 * 1024) for key, value in stats.items()
            if key in {
                "anon", "file", "kernel", "slab", "shmem", "sock", "pagetables",
                "active_file", "inactive_file", "slab_reclaimable",
            }
        },
        "slab_reclaimable_mb": stats.get("slab_reclaimable", 0) // (1024 * 1024),
        # File cache is reported separately, never treated as guaranteed free
        # memory. shmem/tmpfs is included in file accounting but is not ordinary
        # reclaimable page cache, so expose it rather than subtracting it.
        "file_cache_mb": stats.get("file", 0) // (1024 * 1024),
        "active_file_mb": stats.get("active_file", 0) // (1024 * 1024),
        "inactive_file_mb": stats.get("inactive_file", 0) // (1024 * 1024),
        "shmem_mb": stats.get("shmem", 0) // (1024 * 1024),
        "effective_current_mb": effective_current // (1024 * 1024) if effective_current is not None else None,
        "effective_available_mb": None,
        "working_set_mb": working_set,
        "memory_peak_mb": (
            memory_peak // (1024 * 1024) if memory_peak is not None else None
        ),
        "memory_events": _memory_events(root),
        "memory_pressure": _memory_pressure(root),
    }
    if limit is not None and current is not None:
        snapshot["available_mb"] = max(0, snapshot["limit_mb"] - snapshot["current_mb"])
        snapshot["effective_available_mb"] = max(
            0, snapshot["limit_mb"] - snapshot["effective_current_mb"]
        )
    elif current is not None:
        fallback = _meminfo_available_mb()
        if fallback is not None:
            snapshot["available_mb"] = fallback
            snapshot["effective_available_mb"] = fallback
    if snapshot["available_mb"] is None and limit is None:
        fallback = _meminfo_available_mb()
        if fallback is not None:
            snapshot["available_mb"] = fallback
            snapshot["effective_available_mb"] = fallback
    return snapshot


def working_set_mb(snapshot: dict) -> int | None:
    """Resident working set in MB.

    anon + active_file + shmem + resident kernel, where resident kernel is
    the "kernel" counter minus its reclaimable-slab component (cgroup v2:
    kernel >= slab >= slab_reclaimable), clamped at zero. When
    slab_reclaimable is absent the whole kernel counter is charged.
    Derived from memory.stat when the snapshot carries the per-key values
    (tests and older snapshots). Returns None when any component is missing.
    """
    value = snapshot.get("working_set_mb")
    if isinstance(value, int):
        return value
    stats = snapshot.get("memory_stat_mb")
    if isinstance(stats, dict) and all(
        isinstance(stats.get(key), int)
        for key in ("anon", "active_file", "shmem", "kernel")
    ):
        kernel_resident = max(0, int(stats["kernel"]))
        slab_reclaimable = stats.get("slab_reclaimable")
        if isinstance(slab_reclaimable, int):
            kernel_resident = max(
                0, kernel_resident - max(0, int(slab_reclaimable))
            )
        return (
            max(0, int(stats["anon"]))
            + max(0, int(stats["active_file"]))
            + max(0, int(stats["shmem"]))
            + kernel_resident
        )
    return None


def memory_headroom_mb(snapshot: dict) -> int | None:
    """Headroom above the resident working set, in MB (None when unknown).

    Prefer limit-minus-working-set: inactive page cache charged to
    memory.current is reclaimable by the kernel on demand, so raw
    limit-minus-current understates the room a new allocation actually
    has and permanently deferred heavy stages after I/O-heavy stages
    (surface discovery) populated cache on the 512-MiB worker. Fall back
    to cache-adjusted effective availability, then to raw availability.
    """
    limit = snapshot.get("limit_mb")
    working_set = working_set_mb(snapshot)
    if isinstance(limit, int) and isinstance(working_set, int):
        return max(0, limit - working_set)
    effective = snapshot.get("effective_available_mb")
    if isinstance(effective, int):
        return effective
    available = snapshot.get("available_mb")
    return available if isinstance(available, int) else None


def process_memory_top(limit: int = 6) -> list[dict[str, int | str]]:
    """Return bounded process RSS metadata without reading command lines or secrets."""
    rows: list[dict[str, int | str]] = []
    try:
        entries = os.scandir("/proc")
    except OSError:
        return rows
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            name = ""
            rss_kb = 0
            try:
                with open(f"/proc/{entry.name}/status", encoding="utf-8") as handle:
                    for line in handle:
                        if line.startswith("Name:"):
                            name = line.split(":", 1)[1].strip()[:40]
                        elif line.startswith("VmRSS:"):
                            parts = line.split()
                            rss_kb = int(parts[1]) if len(parts) > 1 else 0
                            break
            except (OSError, ValueError, IndexError):
                continue
            if rss_kb > 0:
                rows.append({"pid": int(entry.name), "name": name, "rss_mb": rss_kb // 1024})
    return sorted(rows, key=lambda row: int(row["rss_mb"]), reverse=True)[:max(1, min(int(limit), 10))]


def _int_setting(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


def memory_ceiling_mb() -> int:
    """Soft cgroup memory ceiling for launching memory-heavy subprocesses."""
    return _int_setting("HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB", 220, 0, 8192)


def memory_floor_mb() -> int:
    """Minimum cache-adjusted headroom required for a heavy stage."""
    return _int_setting("HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB", 256, 0, 4096)


def raw_memory_floor_mb() -> int:
    """Hard reserve that must remain even if page cache is reclaimable."""
    return _int_setting("HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB", 256, 0, 4096)


def cpu_ceiling() -> float:
    """Optional CPU pressure ceiling; disabled by default (0)."""
    try:
        # Match the small Northflank worker's 0.2-core quota: recent usage at
        # 0.18-0.19 is normal near-saturation, not a reason to starve serialized
        # Nuclei/browser work forever. Memory remains the primary OOM guard.
        value = float(os.getenv("HUNTER350_RESOURCE_GUARD_CPU_CEILING", "0"))
    except (TypeError, ValueError):
        value = 0.0
    return max(0.0, min(value, 8.0))


def cooldown_seconds() -> int:
    return _int_setting("HUNTER350_RESOURCE_GUARD_COOLDOWN_SECONDS", 60, 30, 3600)


_CPU_SAMPLE: dict = {"usage_usec": None, "wall": None}


def cpu_fraction() -> float | None:
    """Fraction of one core used since the previous call (cgroup v2 cpu.stat).

    The first call only primes the sample and returns None (unknown). The
    sample is deliberately process-lifetime wide: a bursty single reading is
    less meaningful than sustained usage between research cycles.
    """
    try:
        with open(f"{_cgroup_root()}/cpu.stat", encoding="utf-8") as handle:
            fields = {
                parts[0]: int(parts[1])
                for parts in (line.split() for line in handle if len(line.split()) >= 2)
            }
    except (OSError, ValueError, IndexError):
        return None
    usage = fields.get("usage_usec")
    if usage is None:
        return None
    now = time.monotonic()
    previous_usage = _CPU_SAMPLE["usage_usec"]
    previous_wall = _CPU_SAMPLE["wall"]
    _CPU_SAMPLE["usage_usec"] = usage
    _CPU_SAMPLE["wall"] = now
    if previous_usage is None or previous_wall is None:
        return None
    elapsed = now - previous_wall
    if elapsed <= 0:
        return None
    used_seconds = max(0, usage - previous_usage) / 1_000_000
    return min(1.0, used_seconds / elapsed / 1.0)


def _cpu_stat_now() -> int | None:
    try:
        with open(f"{_cgroup_root()}/cpu.stat", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("usage_usec"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def measure_pressure() -> dict:
    """One-shot pressure snapshot: memory plus CPU use since the last call."""
    snapshot = memory_snapshot()
    usage_now = _cpu_stat_now()
    now = time.monotonic()
    previous_usage = _CPU_SAMPLE["usage_usec"]
    previous_wall = _CPU_SAMPLE["wall"]
    cpu = None
    if (usage_now is not None and previous_usage is not None
            and previous_wall is not None and now - previous_wall > 0):
        cpu = min(
            1.0,
            max(0, usage_now - previous_usage) / 1_000_000 / (now - previous_wall),
        )
    _CPU_SAMPLE["usage_usec"] = usage_now
    _CPU_SAMPLE["wall"] = now
    snapshot["cpu_fraction"] = cpu
    return snapshot


# Stage -> (deferred_until, reason). Process-local: a worker restart clears
# pressure anyway, so persistence would only delay recovery.
_COOLDOWNS: dict[str, tuple[float, str]] = {}
# Inside a cooldown window a stage is re-sampled at most this often: pressure
# can clear when a heavy stage exits (browser/nuclei subprocess gone, page
# cache reclaimed). A permanently stale 60s cache kept live validation
# RESOURCE_GUARD_DEFERRED after a brief 488MB peak in production, while the
# resample interval still prevents tight re-check loops.
_COOLDOWN_RESAMPLE_SECONDS = 10.0
_COOLDOWN_LAST_SAMPLE: dict[str, float] = {}


def reset_resource_guard_state() -> None:
    _COOLDOWNS.clear()
    _COOLDOWN_LAST_SAMPLE.clear()
    _CPU_SAMPLE["usage_usec"] = None
    _CPU_SAMPLE["wall"] = None


def release_process_memory() -> bool:
    """Collect unreachable objects and return free glibc arenas before a heavy stage.

    This is best-effort: non-glibc runtimes simply return False. It never changes
    cgroup limits or bypasses the memory guard.
    """
    gc.collect()
    try:
        trim = getattr(ctypes.CDLL(None), "malloc_trim", None)
        if trim is None:
            return False
        trim.argtypes = [ctypes.c_size_t]
        trim.restype = ctypes.c_int
        return bool(trim(0))
    except (AttributeError, OSError, TypeError, ValueError):
        return False


def heavy_stage_deferred(
    stage: str, *, sample: bool = True, raw_floor_mb: int | None = None,
) -> tuple[bool, str]:
    """Return (deferred, reason) for a heavy stage such as nuclei or browser_recon.

    Within a stage's cooldown the answer is cached, so repeated calls in one
    cycle never re-sample. Ceiling value 0 disables the corresponding check.
    """
    now = time.monotonic()
    cached = _COOLDOWNS.get(stage)
    if cached and cached[0] > now:
        last_sample = _COOLDOWN_LAST_SAMPLE.get(stage, 0.0)
        if not sample or (now - last_sample) < _COOLDOWN_RESAMPLE_SECONDS:
            return True, cached[1]
        # Re-sample: the cached deferral may be stale (memory freed by a
        # stage exit, browser closed, cache reclaimed). Production symptom:
        # live validation stayed RESOURCE_GUARD_DEFERRED for the whole
        # cooldown after brief 488MB pressure cleared.
        _COOLDOWNS.pop(stage, None)
        _COOLDOWN_LAST_SAMPLE.pop(stage, None)
    elif cached:
        _COOLDOWNS.pop(stage, None)
        _COOLDOWN_LAST_SAMPLE.pop(stage, None)
    if sample:
        release_process_memory()
        pressure = measure_pressure()
    else:
        pressure = {}
    reasons: list[str] = []
    ceiling = memory_ceiling_mb()
    # Use the conservative cache-adjusted estimate for the configurable soft
    # ceiling/floor. cgroup v2 charges inactive page cache to memory.current even
    # though the kernel can reclaim much of it; comparing only raw counters
    # starved Chromium indefinitely on the 512-MiB worker. The estimate credits
    # only 75% of inactive file cache and reclaimable slab (never shmem, active
    # cache, or anonymous memory).
    raw_current = pressure.get("current_mb")
    effective_current = pressure.get("effective_current_mb")
    admission_current = effective_current if effective_current is not None else raw_current
    if pressure.get("limit_mb") is not None and raw_current is None:
        reasons.append("memory=unknown(cgroup_current_unavailable)")
    if ceiling and admission_current is not None and admission_current >= ceiling:
        suffix = (
            f"(raw={raw_current}MB)"
            if raw_current is not None and raw_current != admission_current else ""
        )
        reasons.append(f"memory={admission_current}MB{suffix}>=ceiling={ceiling}MB")
    floor = memory_floor_mb()
    raw_available = pressure.get("available_mb")
    effective_available = pressure.get("effective_available_mb")
    admission_available = (
        effective_available if effective_available is not None else raw_available
    )
    if floor and admission_available is not None and admission_available < floor:
        suffix = (
            f"(raw={raw_available}MB)"
            if raw_available is not None and raw_available != admission_available else ""
        )
        reasons.append(
            f"memory_available={admission_available}MB{suffix}<floor={floor}MB"
        )
    # Cache credit never removes the kernel-headroom backstop. This independent
    # reserve protects against a sudden allocation spike or non-reclaimable
    # pages being misclassified by a container/runtime. It is measured as
    # headroom above the resident working set (falling back to cache-adjusted
    # effective headroom): measuring limit-minus-current instead double-counts
    # inactive page cache the kernel reclaims on demand and permanently
    # deferred heavy stages after I/O-heavy stages populated cache. The
    # reserve value itself is unchanged.
    raw_floor = (
        raw_memory_floor_mb() if raw_floor_mb is None
        else max(0, min(int(raw_floor_mb), 4096))
    )
    headroom = memory_headroom_mb(pressure)
    if raw_floor and headroom is not None and headroom < raw_floor:
        reasons.append(
            f"memory_available={headroom}MB(raw_floor={raw_floor}MB)"
            f"<raw_floor={raw_floor}MB"
        )
    cpu_ceiling_value = cpu_ceiling()
    cpu = pressure.get("cpu_fraction")
    if cpu_ceiling_value and cpu is not None and cpu >= cpu_ceiling_value:
        reasons.append(f"cpu={cpu:.2f}>=ceiling={cpu_ceiling_value:.2f}")
    if not reasons:
        return False, ""
    reason = ";".join(reasons)
    _COOLDOWNS[stage] = (now + cooldown_seconds(), reason)
    _COOLDOWN_LAST_SAMPLE[stage] = now
    return True, reason


class _StageCoordinator:
    """Fair shared/exclusive gate for bounded-memory research stages.

    Shared slots allow independent low-memory work to overlap. An exclusive
    browser stage blocks new shared work while queued and waits for all current
    shared work to drain. This is process-local by design: the worker runs one
    orchestrator process; subprocesses are owned and reaped by their stage.
    """

    def __init__(self):
        self._condition = threading.Condition()
        self._active_shared = 0
        self._exclusive_active = False
        self._exclusive_waiters = 0

    @staticmethod
    def _shared_limit() -> int:
        return _int_setting("HUNTER350_RESOURCE_GUARD_CONCURRENT_SLOTS", 3, 1, 8)

    def _shared_memory_admitted(self) -> bool:
        """Keep a reclaim-adjusted reserve; fail back to one slot if usage is unknown.

        Headroom is measured above the resident working set: raw
        limit-minus-current would stall shared stages indefinitely after
        cache-heavy work, because userspace trimming cannot shrink page
        cache -- only kernel reclaim under allocation pressure can, and
        a waiting stage applies no pressure.
        """
        headroom = memory_headroom_mb(memory_snapshot())
        if not isinstance(headroom, int):
            return self._active_shared == 0
        floor = _int_setting(
            "HUNTER350_RESOURCE_GUARD_SHARED_RAW_FLOOR_MB", 96, 0, 4096
        )
        return not floor or headroom >= floor

    @contextmanager
    def slot(self, *, exclusive: bool):
        with self._condition:
            if exclusive:
                self._exclusive_waiters += 1
                try:
                    while self._exclusive_active or self._active_shared:
                        self._condition.wait()
                    self._exclusive_active = True
                finally:
                    self._exclusive_waiters -= 1
            else:
                while (
                    self._exclusive_active
                    or self._exclusive_waiters
                    or self._active_shared >= self._shared_limit()
                    or not self._shared_memory_admitted()
                ):
                    self._condition.wait(timeout=1.0)
                self._active_shared += 1
        try:
            yield
        finally:
            with self._condition:
                if exclusive:
                    self._exclusive_active = False
                else:
                    self._active_shared = max(0, self._active_shared - 1)
                self._condition.notify_all()


_STAGE_COORDINATOR = _StageCoordinator()


def _memory_stage(name: str, *, exclusive: bool):
    """Run a scheduled stage and attribute its RSS/cgroup delta.

    Shared stages may overlap within the configured slot and raw-headroom limits;
    exclusive stages (Chromium) drain and block all shared slots. The before/after
    samples identify which stage retains or allocates memory.
    """
    stage = str(name or "unknown")[:64]

    def decorate(function):
        @wraps(function)
        def measured(*args, **kwargs):
            with _STAGE_COORDINATOR.slot(exclusive=exclusive):
                before = memory_snapshot()
                started = time.monotonic()
                error_type = "none"
                stop_sampling = threading.Event()
                peak = {
                    "current_mb": before.get("current_mb"),
                    "file_cache_mb": before.get("file_cache_mb", 0),
                    "inactive_file_mb": before.get("inactive_file_mb", 0),
                    "active_file_mb": before.get("active_file_mb", 0),
                    "shmem_mb": before.get("shmem_mb", 0),
                    "slab_reclaimable_mb": before.get("slab_reclaimable_mb", 0),
                    "anon_mb": before.get("memory_stat_mb", {}).get("anon", 0),
                    "processes": {
                        str(row.get("pid") or row.get("name") or "unknown"): dict(row)
                        for row in process_memory_top(8)
                    },
                    "sample_error": "",
                }

                def sample_stage_memory() -> None:
                    while not stop_sampling.wait(0.5):
                        try:
                            snapshot = memory_snapshot()
                            current = snapshot.get("current_mb")
                            if isinstance(current, int):
                                peak["current_mb"] = max(
                                    current, peak["current_mb"] or 0
                                )
                            for key in (
                                "file_cache_mb", "inactive_file_mb", "active_file_mb",
                                "shmem_mb", "slab_reclaimable_mb", "working_set_mb",
                            ):
                                value = snapshot.get(key)
                                if isinstance(value, int):
                                    peak[key] = max(value, peak.get(key, 0))
                            anon = snapshot.get("memory_stat_mb", {}).get("anon")
                            if isinstance(anon, int):
                                peak["anon_mb"] = max(anon, peak.get("anon_mb", 0))
                            for row in process_memory_top(8):
                                pid = str(row.get("pid") or row.get("name") or "unknown")
                                previous = peak["processes"].get(pid)
                                if previous is None or int(row["rss_mb"]) > int(previous["rss_mb"]):
                                    peak["processes"][pid] = dict(row)
                            # Keep attribution bounded during long-running discovery;
                            # retain the largest observed processes, including short-lived
                            # Chromium children, rather than every PID seen in the stage.
                            if len(peak["processes"]) > 12:
                                largest = sorted(
                                    peak["processes"].values(),
                                    key=lambda item: int(item["rss_mb"]),
                                    reverse=True,
                                )[:12]
                                peak["processes"] = {
                                    str(item.get("pid") or item.get("name") or "unknown"): item
                                    for item in largest
                                }
                        except Exception as sample_exc:  # noqa: BLE001 - diagnostics must not fail the stage
                            peak["sample_error"] = type(sample_exc).__name__

                sampler = threading.Thread(
                    target=sample_stage_memory,
                    name=f"h350-memory-{stage[:24]}",
                    daemon=True,
                )
                sampler.start()
                try:
                    return function(*args, **kwargs)
                except BaseException as exc:
                    error_type = type(exc).__name__
                    raise
                finally:
                    stop_sampling.set()
                    sampler.join()
                    release_process_memory()
                    after = memory_snapshot()
                    before_mb = before.get("current_mb")
                    after_mb = after.get("current_mb")
                    events_before = before.get("memory_events", {})
                    events_after = after.get("memory_events", {})
                    events_delta = {
                        key: max(0, int(events_after.get(key, 0)) - int(events_before.get(key, 0)))
                        for key in set(events_before) | set(events_after)
                    }
                    delta = (after_mb - before_mb
                             if isinstance(before_mb, int) and isinstance(after_mb, int)
                             else "unknown")
                    peak_processes = sorted(
                        peak["processes"].values(),
                        key=lambda row: int(row["rss_mb"]),
                        reverse=True,
                    )[:6]
                    print(
                        f"Memory stage [{stage}]: elapsed={time.monotonic() - started:.1f}s; "
                        f"cgroup_before={before_mb}MB; cgroup_after={after_mb}MB; "
                        f"delta={delta}MB; sampled_peak={peak.get('current_mb')}MB; "
                        f"peak_file_cache={peak.get('file_cache_mb')}MB; "
                        f"peak_inactive_file={peak.get('inactive_file_mb')}MB; "
                        f"peak_active_file={peak.get('active_file_mb')}MB; "
                        f"peak_shmem={peak.get('shmem_mb')}MB; "
                        f"peak_slab_reclaimable={peak.get('slab_reclaimable_mb')}MB; "
                        f"peak_anon={peak.get('anon_mb')}MB; "
                        f"peak_working_set={peak.get('working_set_mb')}MB; "
                        f"working_set_after={after.get('working_set_mb')}MB; "
                        f"limit={after.get('limit_mb')}MB; "
                        f"available={after.get('available_mb')}MB; "
                        f"peak_process_rss_top={peak_processes}; "
                        f"process_rss_after={process_memory_top(4)}; "
                        f"memory_events_before={events_before}; "
                        f"memory_events_after={events_after}; "
                        f"memory_events_delta={events_delta}; "
                        f"sampler_error={peak.get('sample_error') or 'none'}; error={error_type}.",
                        flush=True,
                    )
        return measured
    return decorate


def serialized_memory_stage(name: str):
    """Measure a low-memory stage that may share bounded execution slots."""
    return _memory_stage(name, exclusive=False)


def exclusive_memory_stage(name: str):
    """Measure a memory-dominant stage that must run without other managed work."""
    return _memory_stage(name, exclusive=True)
