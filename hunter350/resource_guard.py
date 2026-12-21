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
import time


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


def memory_snapshot() -> dict:
    """Current/limit/available memory in MB from cgroup v2 (MemAvailable fallback)."""
    root = _cgroup_root()
    current = _read_int_file(f"{root}/memory.current")
    limit = _read_int_file(f"{root}/memory.max")
    snapshot: dict = {"current_mb": None, "limit_mb": None, "available_mb": None}
    if current is not None:
        snapshot["current_mb"] = current // (1024 * 1024)
    if limit is not None:
        snapshot["limit_mb"] = limit // (1024 * 1024)
        # Cgroup free memory is only meaningful when both values are known.
        # Never subtract None, and do not substitute host MemAvailable for a
        # missing cgroup current value: it can overstate this container's headroom.
        if snapshot["current_mb"] is not None:
            snapshot["available_mb"] = max(
                0, snapshot["limit_mb"] - snapshot["current_mb"]
            )
    elif snapshot["current_mb"] is not None:
        fallback = _meminfo_available_mb()
        if fallback is not None:
            snapshot["available_mb"] = fallback
    if snapshot["available_mb"] is None and limit is None:
        fallback = _meminfo_available_mb()
        if fallback is not None:
            snapshot["available_mb"] = fallback
    return snapshot


def _int_setting(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(value, maximum))


def memory_ceiling_mb() -> int:
    """Defer heavy stages when cgroup memory usage reaches this (0 disables)."""
    return _int_setting("HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB", 350, 0, 8192)


def memory_floor_mb() -> int:
    """Defer heavy stages when free memory (limit - usage) falls below this."""
    # Keep at least 96 MB free on the 512 MB tier. Chromium can briefly spike
    # after launch; 32-40 MB of headroom is not a safe operating margin.
    return _int_setting("HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB", 96, 0, 4096)


def cpu_ceiling() -> float:
    """Defer heavy stages when measured CPU use reaches this fraction of one core (0 disables)."""
    try:
        # Match the small Northflank worker's 0.2-core quota: recent usage at
        # 0.18-0.19 is normal near-saturation, not a reason to starve serialized
        # Nuclei/browser work forever. Memory remains the primary OOM guard.
        value = float(os.getenv("HUNTER350_RESOURCE_GUARD_CPU_CEILING", "0.20"))
    except (TypeError, ValueError):
        value = 0.20
    return max(0.0, min(value, 8.0))


def cooldown_seconds() -> int:
    return _int_setting("HUNTER350_RESOURCE_GUARD_COOLDOWN_SECONDS", 300, 30, 3600)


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
    current = pressure.get("current_mb")
    if ceiling and current is not None and current >= ceiling:
        reasons.append(f"memory={current}MB>=ceiling={ceiling}MB")
    floor = memory_floor_mb()
    available = pressure.get("available_mb")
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
