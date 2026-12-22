"""Container liveness/readiness checks for the Hunter350 worker."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

HEARTBEAT = Path(os.getenv("HUNTER350_WORKER_HEARTBEAT", "/data/worker.heartbeat"))


def _health_max_age_seconds(value: str | None = None) -> int:
    """Parse the health threshold without allowing a bad env value to break imports."""
    raw = os.getenv("HUNTER350_HEALTH_MAX_AGE_SECONDS", "180") if value is None else value
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        parsed = 180
    return max(120, min(parsed, 3600))


MAX_AGE_SECONDS = _health_max_age_seconds()


def _worker_cycle_yield_seconds(value: str | None = None) -> int:
    """Mirror the worker's bounded idle interval for truthful health diagnostics."""
    raw = os.getenv("HUNTER350_WORKER_INTERVAL_SECONDS", "60") if value is None else value
    try:
        configured = int(raw)
    except (TypeError, ValueError):
        configured = 60
    return max(30, min(configured, 300))


def _persistent_storage_status() -> dict:
    """Check mount/path readiness without reading or parsing persistent state."""
    state_path = Path(os.getenv("HUNTER350_RESEARCH_STATE", "/data/research.json"))
    parent = state_path.parent
    data_root = Path("/data")
    requires_mount = state_path == data_root or data_root in state_path.parents
    parent_exists = parent.exists()
    writable = parent_exists and os.access(parent, os.W_OK)
    if requires_mount:
        mount_active = data_root.is_mount()
        ready = bool(parent_exists and writable and mount_active)
    else:
        mount_active = None
        ancestor = parent
        while not ancestor.exists() and ancestor != ancestor.parent:
            ancestor = ancestor.parent
        ready = bool(ancestor.exists() and os.access(ancestor, os.W_OK))
    return {"ready": ready, "mount_active": mount_active}


def health_status() -> dict:
    # The removed global HUNTER350_AUTOMATION_APPROVED switch must not appear
    # in health state: authorization is decided independently per program.
    result = {"status": "UNHEALTHY", "heartbeat": str(HEARTBEAT),
              "heartbeat_age_seconds": None, "persistent_storage_ready": False,
              "autonomous_research_enabled": True,
              "autonomous_research_state": "ENABLED",
              "worker_mode": "CONTINUOUS", "cycle_yield_seconds": _worker_cycle_yield_seconds(),
              "program_policy_gate": "RECHECKED_BEFORE_ACTIVE_RESEARCH"}
    try:
        age = max(0.0, time.time() - HEARTBEAT.stat().st_mtime)
        result["heartbeat_age_seconds"] = round(age, 1)
        result["heartbeat_fresh"] = age <= MAX_AGE_SECONDS
    except OSError:
        result["heartbeat_fresh"] = False
    # Liveness must not parse the full research ledger or decrypt the vault
    # every 60 seconds. Those expensive subsystem checks run at worker startup.
    try:
        storage = _persistent_storage_status()
        result["persistent_storage_ready"] = storage["ready"]
        result["storage_mount_active"] = storage["mount_active"]
    except Exception as exc:  # noqa: BLE001 - return a controlled unhealthy result
        result["storage_error"] = type(exc).__name__
    if result["heartbeat_fresh"] and result["persistent_storage_ready"]:
        result["status"] = "HEALTHY"
    return result


def main() -> int:
    status = health_status()
    print(json.dumps(status, sort_keys=True), flush=True)
    return 0 if status["status"] == "HEALTHY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
