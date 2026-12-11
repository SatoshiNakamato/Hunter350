"""Long-running, single-process worker loop for container hosting."""
from __future__ import annotations

import os
import signal
import threading
import time
from collections.abc import Callable

from .autonomous import run_autonomous_hunt
from .fixture_service import start_fixture_service, stop_fixture_service
from .class_fixture_adapters import run_class_fixture_suite


def _interval_seconds() -> int:
    raw = os.getenv("HUNTER350_WORKER_INTERVAL_SECONDS", "60")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("HUNTER350_WORKER_INTERVAL_SECONDS must be an integer.") from exc
    return max(60, min(value, 86400))


def run_worker(
    interval_seconds: int | None = None,
    *,
    max_cycles: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    hunt_fn: Callable[[], int] = run_autonomous_hunt,
    fixture_self_test_fn: Callable[..., dict] = run_class_fixture_suite,
) -> int:
    """Run the loopback fixture contract service, then sequential research cycles."""
    interval = _interval_seconds() if interval_seconds is None else max(60, min(int(interval_seconds), 86400))
    stop = threading.Event()

    def request_stop(signum, frame):
        print(f"Worker received signal {signum}; stopping after the current cycle.", flush=True)
        stop.set()

    previous = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[sig] = signal.signal(sig, request_stop)
        except ValueError:
            previous = {}
            break

    fixture_url = start_fixture_service()
    os.environ["H350_CLASS_FIXTURE_URL"] = fixture_url
    print("Local class-fixture contract service ready at 127.0.0.1:8765; synthetic-only mode.", flush=True)
    try:
        fixture_check = fixture_self_test_fn(program_authorized=True, scope_rechecked=True)
        tested = int(fixture_check.get("classes_tested", 0))
        passed = int(fixture_check.get("classes_contracts_passed", 0))
        reportable = int(fixture_check.get("reportable_findings", 0))
        mode = fixture_check.get("mode", "unknown")
        print(
            f"Startup fixture self-test: status={fixture_check.get('status')} "
            f"mode={mode} contracts={passed}/{tested} reportable={reportable}. "
            "Synthetic contract testing only; not live vulnerability proof.",
            flush=True,
        )
        if fixture_check.get("status") != "COMPLETED" or passed != tested or reportable != 0:
            print("Startup fixture self-test incomplete; live research remains subject to normal policy and evidence gates.", flush=True)
    except Exception as exc:
        print(f"Startup fixture self-test failed: {type(exc).__name__}; live research remains policy-gated.", flush=True)
    cycles = 0
    try:
        while not stop.is_set() and (max_cycles is None or cycles < max_cycles):
            cycles += 1
            print(f"Worker cycle {cycles} starting; next eligible program is selected automatically.", flush=True)
            try:
                result = hunt_fn()
                print(f"Worker cycle {cycles} finished with status {result}.", flush=True)
            except Exception as exc:
                print(f"Worker cycle {cycles} failed: {type(exc).__name__}.", flush=True)
            if max_cycles is not None and cycles >= max_cycles:
                break
            stop.wait(interval) if sleep_fn is time.sleep else sleep_fn(interval)
    finally:
        stop_fixture_service()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0
