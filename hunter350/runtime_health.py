"""Container liveness/readiness checks for the Northflank worker."""
from __future__ import annotations
import json
import os
import sys
import time
from pathlib import Path


def _health_max_age_seconds(raw: str | None) -> int:
    """Parse the health threshold defensively; bad deployment config must not break import."""
    try:
        value = int(str(raw if raw is not None else "180").strip())
    except (TypeError, ValueError):
        value = 180
    return max(120, min(value, 3600))


HEARTBEAT = Path(os.getenv("HUNTER350_WORKER_HEARTBEAT", "/data/worker.heartbeat"))
MAX_AGE_SECONDS = _health_max_age_seconds(os.getenv("HUNTER350_HEALTH_MAX_AGE_SECONDS"))


def health_status() -> dict:
    automation_approved = os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() == "true"
    result = {"status": "UNHEALTHY", "heartbeat": str(HEARTBEAT),
              "heartbeat_age_seconds": None, "persistent_storage_ready": False,
              "autonomous_research_enabled": automation_approved,
              "autonomous_research_state": "ENABLED" if automation_approved else "PAUSED_APPROVAL_REQUIRED",
              "worker_mode": "CONTINUOUS", "cycle_yield_seconds": 1,
              "program_policy_gate": "RECHECKED_BEFORE_ACTIVE_RESEARCH",
              "health_max_age_seconds": MAX_AGE_SECONDS}
    try:
        age = max(0.0, time.time() - HEARTBEAT.stat().st_mtime)
        result["heartbeat_age_seconds"] = round(age, 1)
        result["heartbeat_fresh"] = age <= MAX_AGE_SECONDS
    except OSError:
        result["heartbeat_fresh"] = False
    if os.getenv("HUNTER350_ACCOUNT_VAULT_KEY", "").strip():
        try:
            from .account_vault import AccountVault
            result["account_vault_status"] = AccountVault().health_status().get("status", "UNKNOWN")
        except Exception as exc:
            result["account_vault_status"] = "ERROR_" + type(exc).__name__
    else:
        result["account_vault_status"] = "NOT_CONFIGURED"
    try:
        from .research_memory import ResearchMemory
        storage = ResearchMemory().storage_status()
        result["persistent_storage_ready"] = storage.get("ready") is True
        result["storage_mount_active"] = storage.get("data_mount_active")
    except Exception as exc:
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
