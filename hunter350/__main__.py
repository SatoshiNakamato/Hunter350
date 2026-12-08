"""Hunter-350 entry point for continuous workers and scheduled GitHub Actions runs."""
from __future__ import annotations

import argparse
import os
import time

from .access_control import run_owned_org_check
from .alerts import send_test_email
from .engine import run_cycle
from .findings import HALT_FILE
from .scope import fetch_policy, validate_target


def env_bool(name: str, default: bool = False) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def run_once() -> int:
    raw_targets = [x.strip() for x in os.getenv("HUNTER_TARGETS", "").split(",") if x.strip()]
    targets = sorted({validate_target(x) for x in raw_targets})
    if not targets:
        print("BLOCKED: no valid exact in-scope targets configured.")
        return 2
    timeout = min(20, max(5, int(os.getenv("REQUEST_TIMEOUT", "12"))))
    print(f"Hunter-350 scheduled run; targets={targets}")
    if os.path.exists(HALT_FILE):
        print("PAUSED: data/HALT exists. Manual review required before another scan.")
        return 0
    try:
        _, policy = fetch_policy(timeout)
        print(f"Policy checked at {policy.checked_at}; blackout={policy.blackout_active}")
        if not env_bool("HUNTER_ARMED", False):
            print("DISARMED: HUNTER_ARMED is false; no target testing performed.")
            return 0
        if policy.blackout_active:
            print("BLACKOUT ACTIVE: testing paused.")
            return 0

        access_result = run_owned_org_check(timeout)
        if access_result is not None:
            print(
                "Owned-org access check: "
                f"HTTP {access_result.status}; outcome={access_result.outcome}"
            )
            if access_result.outcome == "potential_cross_org_access":
                print("HALTED: potential cross-organization access; review email and evidence.")
                return 0

        stopped = run_cycle(targets, timeout, delay=2.0, evidence_path="data/observations.jsonl")
        print("Cycle stopped after a potential finding." if stopped else "Cycle completed.")
        return 0
    except Exception as exc:
        print(f"Cycle blocked (fail-closed): {type(exc).__name__}: {exc}")
        return 1


def main() -> None:
    parser = argparse.ArgumentParser(description="Hunter-350 safe bug-bounty research runner")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--once", action="store_true", help="Run one cycle and exit (GitHub Actions)")
    mode.add_argument("--test-email", action="store_true", help="Send a configuration test email")
    args = parser.parse_args()
    if args.test_email:
        send_test_email()
        return
    if args.once:
        raise SystemExit(run_once())

    poll = max(900, int(os.getenv("POLL_SECONDS", "3600")))
    print("Hunter-350 continuous worker starting")
    while True:
        run_once()
        time.sleep(poll)


if __name__ == "__main__":
    main()
