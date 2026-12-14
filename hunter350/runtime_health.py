"""Container liveness/readiness checks for the Northflank worker."""
from __future__ import annotations
import json
import math
import os
import sys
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


def _cycle_progress_status(path: Path | None = None, now: float | None = None) -> dict:
    """Detect a stuck active research cycle without treating intentional quota waits as stalls."""
    progress_path = (Path(os.getenv("HUNTER350_WORKER_CYCLE_PROGRESS", str(HEARTBEAT.with_name("worker-cycle.json"))))
                     if path is None else Path(path))
    current = time.time() if now is None else float(now)
    try:
        if progress_path.is_symlink():
            raise ValueError("symlink")
        data = json.loads(progress_path.read_text(encoding="utf-8"))
        phase = data.get("phase")
        updated_at = data.get("updated_at")
        if phase not in {"RUNNING", "IDLE"} or isinstance(updated_at, bool) or not isinstance(updated_at, (int, float)) or not math.isfinite(updated_at):
            raise ValueError("invalid progress")
        age = max(0.0, current - float(updated_at))
        max_cycle_age = _health_cycle_max_age_seconds()
        stalled = phase == "RUNNING" and age > max_cycle_age
        return {
            "valid": not stalled,
            "phase": phase,
            "cycle": data.get("cycle") if isinstance(data.get("cycle"), int) and not isinstance(data.get("cycle"), bool) else None,
            "age_seconds": round(age, 1),
            "stalled": stalled,
            "max_running_age_seconds": max_cycle_age,
        }
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {
            "valid": False,
            "phase": "UNKNOWN",
            "cycle": None,
            "age_seconds": None,
            "stalled": False,
            "max_running_age_seconds": _health_cycle_max_age_seconds(),
        }


def _health_cycle_max_age_seconds(value: str | None = None) -> int:
    raw = os.getenv("HUNTER350_CYCLE_MAX_AGE_SECONDS", "3600") if value is None else value
    try:
        parsed = int(raw)
    except (TypeError, ValueError):
        parsed = 3600
    return max(120, min(parsed, 7200))


def health_status() -> dict:
    automation_approved = os.getenv("HUNTER350_AUTOMATION_APPROVED", "false").strip().lower() == "true"
    result = {"status": "UNHEALTHY", "heartbeat": str(HEARTBEAT),
              "heartbeat_age_seconds": None, "persistent_storage_ready": False,
              "autonomous_research_enabled": automation_approved,
              "autonomous_research_state": "ENABLED" if automation_approved else "PAUSED_APPROVAL_REQUIRED",
              "worker_mode": "CONTINUOUS", "cycle_yield_seconds": 1,
              "program_policy_gate": "RECHECKED_BEFORE_ACTIVE_RESEARCH"}
    try:
        age = max(0.0, time.time() - HEARTBEAT.stat().st_mtime)
        result["heartbeat_age_seconds"] = round(age, 1)
        result["heartbeat_fresh"] = age <= MAX_AGE_SECONDS
    except OSError:
        result["heartbeat_fresh"] = False
    cycle = _cycle_progress_status()
    result["cycle_progress"] = cycle
    result["cycle_progress_valid"] = cycle["valid"]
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
    if result["heartbeat_fresh"] and result["cycle_progress_valid"] and result["persistent_storage_ready"]:
        result["status"] = "HEALTHY"
    return result


def main() -> int:
    status = health_status()
    print(json.dumps(status, sort_keys=True), flush=True)
    return 0 if status["status"] == "HEALTHY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
