"""Hunter-350 worker entry point."""
from __future__ import annotations

import os
import time

from .engine import run_cycle
from .findings import HALT_FILE
from .scope import fetch_policy, validate_target


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def main() -> None:
    raw_targets = [x.strip() for x in os.getenv("HUNTER_TARGETS", "").split(",") if x.strip()]
    targets = sorted({validate_target(x) for x in raw_targets})
    if not targets:
        raise SystemExit("No valid exact in-scope targets configured.")
    armed = env_bool("HUNTER_ARMED", False)
    poll = max(900, int(os.getenv("POLL_SECONDS", "3600")))
    timeout = min(20, max(5, int(os.getenv("REQUEST_TIMEOUT", "12"))))
    print(f"Hunter-350 starting; targets={targets}; armed={armed}")
    while True:
        if os.path.exists(HALT_FILE):
            print("PAUSED after potential finding. Review the email/evidence, then manually remove data/HALT to resume.")
            time.sleep(300)
            continue
        try:
            _, policy = fetch_policy(timeout)
            print(f"Policy checked at {policy.checked_at}; blackout={policy.blackout_active}")
            if not armed:
                print("DISARMED: enroll every test account, then set HUNTER_ARMED=true.")
            elif policy.blackout_active:
                print("BLACKOUT ACTIVE: testing paused.")
            else:
                run_cycle(targets, timeout, delay=2.0, evidence_path="data/observations.jsonl")
        except Exception as exc:
            print(f"Cycle blocked: {type(exc).__name__}: {exc}")
        time.sleep(poll)


if __name__ == "__main__":
    main()
