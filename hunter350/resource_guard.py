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
import re
import time
from contextlib import contextmanager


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
                    "pagetables", "inactive_file", "slab_reclaimable",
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


def memory_snapshot() -> dict:
    """Raw and conservatively reclaimability-adjusted cgroup-v2 memory in MB."""
    root = _cgroup_root()
    current = _read_int_file(f"{root}/memory.current")
    limit = _read_int_file(f"{root}/memory.max")
    stats = _memory_stat(root)
    reclaimable_bytes = stats.get("inactive_file", 0) + stats.get("slab_reclaimable", 0)
    # Credit only 75% of inactive file cache/reclaimable slab. The remaining
    # quarter is retained as a safety reserve; anonymous memory is never credited.
    reclaimable_credit = reclaimable_bytes * 3 // 4
    effective_current = max(0, current - reclaimable_credit) if current is not None else None
    snapshot: dict = {
        "current_mb": current // (1024 * 1024) if current is not None else None,
        "limit_mb": limit // (1024 * 1024) if limit is not None else None,
        "available_mb": None,
        "reclaimable_mb": reclaimable_bytes // (1024 * 1024),
        "memory_stat_mb": {
            key: value // (1024 * 1024) for key, value in stats.items()
            if key in {"anon", "file", "kernel", "slab", "shmem", "sock", "pagetables"}
        },
        "effective_current_mb": effective_current // (1024 * 1024) if effective_current is not None else None,
        "effective_available_mb": None,
        "memory_peak_mb": (
            _read_int_file(f"{root}/memory.peak") // (1024 * 1024)
            if _read_int_file(f"{root}/memory.peak") is not None else None
        ),
        "memory_events": _memory_events(root),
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
    """Optional memory-usage ceiling; disabled by default (0)."""
    return _int_setting("HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB", 0, 0, 8192)


def memory_floor_mb() -> int:
    """Keep a small emergency headroom reserve before launching heavy stages."""
    # Retain a modest 64 MB emergency reserve on small containers. The
    # arbitrary 350 MB usage ceiling is disabled; this reserve only avoids OOM.
    return _int_setting("HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB", 64, 0, 4096)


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
            fields = dict(
                (parts[0], int(parts[1]))
                for parts in (line.split() for line in handle if len(line.split()) >= 2)
            )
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


def reset_resource_guard_state() -> None:
    _COOLDOWNS.clear()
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


def heavy_stage_deferred(stage: str, *, sample: bool = True) -> tuple[bool, str]:
    """Return (deferred, reason) for a heavy stage such as nuclei or browser_recon.

    Within a stage's cooldown the answer is cached, so repeated calls in one
    cycle never re-sample. Ceiling value 0 disables the corresponding check.
    """
    now = time.time()
    cached = _COOLDOWNS.get(stage)
    if cached and cached[0] > now:
        return True, cached[1]
    if cached:
        _COOLDOWNS.pop(stage, None)
    if sample:
        release_process_memory()
        pressure = measure_pressure()
    else:
        pressure = {}
    reasons: list[str] = []
    ceiling = memory_ceiling_mb()
    current = pressure.get("effective_current_mb", pressure.get("current_mb"))
    raw_current = pressure.get("current_mb")
    if ceiling and current is not None and current >= ceiling:
        suffix = f"(raw={raw_current}MB)" if raw_current is not None and raw_current != current else ""
        reasons.append(f"memory={current}MB{suffix}>=ceiling={ceiling}MB")
    floor = memory_floor_mb()
    # The emergency reserve must use actual cgroup headroom. Reclaimable
    # page cache is only a planning estimate: the kernel may not reclaim it
    # quickly enough to satisfy the next allocation, and memory.current can
    # already be at memory.max while effective_available still looks healthy.
    raw_available = pressure.get("available_mb")
    available = raw_available if raw_available is not None else pressure.get("effective_available_mb")
    if floor and available is not None and available < floor:
        reasons.append(f"memory_available={available}MB<floor={floor}MB")
    cpu_ceiling_value = cpu_ceiling()
    cpu = pressure.get("cpu_fraction")
    if cpu_ceiling_value and cpu is not None and cpu >= cpu_ceiling_value:
        reasons.append(f"cpu={cpu:.2f}>=ceiling={cpu_ceiling_value:.2f}")
    if not reasons:
        return False, ""
    reason = ";".join(reasons)
    _COOLDOWNS[stage] = (now + cooldown_seconds(), reason)
    return True, reason


@contextmanager
def stage_resource_sample(stage: str):
    """Measure wall time, cgroup CPU consumption, and memory around one stage."""
    label = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(stage or "unknown"))[:60] or "unknown"
    started = time.monotonic()
    cpu_started = _cpu_stat_now()
    memory_started = memory_snapshot()
    try:
        yield
    finally:
        elapsed = max(0.0, time.monotonic() - started)
        cpu_finished = _cpu_stat_now()
        memory_finished = memory_snapshot()
        cpu_cores = None
        if cpu_started is not None and cpu_finished is not None and elapsed > 0:
            cpu_cores = max(0.0, (cpu_finished - cpu_started) / 1_000_000 / elapsed)
        print(
            "Resource stage sample: "
            f"stage={label}; elapsed_seconds={elapsed:.2f}; "
            f"cpu_cores={cpu_cores if cpu_cores is not None else 'unknown'}; "
            f"cgroup_start_mb={memory_started.get('current_mb', 'unknown')}; "
            f"cgroup_end_mb={memory_finished.get('current_mb', 'unknown')}; "
            f"cgroup_peak_mb={memory_finished.get('memory_peak_mb', 'unknown')}; "
            f"memory_events={memory_finished.get('memory_events') or 'unavailable'}.",
            flush=True,
        )
