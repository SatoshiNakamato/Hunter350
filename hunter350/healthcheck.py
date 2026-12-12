"""Container health check backed by the worker's persistent-volume heartbeat."""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

DATA = Path("/data")
HEARTBEAT = DATA / "worker-heartbeat.json"


def main() -> int:
    if not DATA.is_dir() or not DATA.is_mount():
        print("UNHEALTHY: /data persistent volume is not mounted.", flush=True)
        return 1
    try:
        row = json.loads(HEARTBEAT.read_text(encoding="utf-8"))
        timestamp = float(row.get("timestamp", 0))
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        print("UNHEALTHY: worker heartbeat is missing or unreadable.", flush=True)
        return 1
    age = time.time() - timestamp
    if row.get("status") != "RUNNING" or age < -30 or age > 90:
        print(f"UNHEALTHY: worker heartbeat stale or invalid (age_seconds={age:.0f}).", flush=True)
        return 1
    print(f"HEALTHY: worker heartbeat age_seconds={age:.0f}; persistent_volume=mounted.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
