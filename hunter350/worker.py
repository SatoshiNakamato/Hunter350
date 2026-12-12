"""Long-running autonomous research worker with quota-aware backoff."""
from __future__ import annotations

import json
import os
import signal
import threading
import time
from collections.abc import Callable
from urllib.error import HTTPError, URLError

from .autonomous import run_autonomous_hunt
from .ai_analysis import test_experiential_connection


def _interval_seconds() -> int:
    raw = os.getenv("HUNTER350_WORKER_INTERVAL_SECONDS", "60")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError("HUNTER350_WORKER_INTERVAL_SECONDS must be an integer.") from exc
    return max(60, min(value, 86400))


def _quota_backoff(previous: int) -> int:
    """Back off on provider/API exhaustion without terminating the 24/7 worker."""
    maximum = max(3600, min(int(os.getenv("HUNTER350_QUOTA_MAX_BACKOFF_SECONDS", "86400")), 172800))
    return min(maximum, max(3600, previous * 2 if previous else 3600))


def _startup_ai_healthcheck() -> None:
    """Verify the configured AI gateway once per worker start; never block research."""
    if not os.getenv("EXPLABS_API_KEY", "").strip():
        print("AI gateway startup check: SKIPPED (EXPLABS_API_KEY is not configured).", flush=True)
        return
    if os.getenv("HUNTER350_STARTUP_AI_TEST", "true").strip().lower() in {"0", "false", "no", "off"}:
        print("AI gateway startup check: DISABLED by HUNTER350_STARTUP_AI_TEST.", flush=True)
        return
    print("AI gateway startup check: requesting Experiential gpt-6.3-astra.", flush=True)
    try:
        result = test_experiential_connection()
        print("AI gateway startup check: SUCCESS " + json.dumps(result, separators=(",", ":")), flush=True)
    except HTTPError as exc:
        print(f"AI gateway startup check: FAILED http_status={exc.code}. API key was not logged.", flush=True)
    except (URLError, TimeoutError, OSError) as exc:
        print(f"AI gateway startup check: FAILED network_error={type(exc).__name__}. API key was not logged.", flush=True)
    except Exception as exc:
        print(f"AI gateway startup check: FAILED error={type(exc).__name__}. API key was not logged.", flush=True)


def run_worker(
    interval_seconds: int | None = None,
    *,
    max_cycles: int | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    hunt_fn: Callable[[], int] = run_autonomous_hunt,
) -> int:
    """Run continuously; quota exhaustion pauses work and retries, not exits."""
    interval = _interval_seconds() if interval_seconds is None else max(60, min(int(interval_seconds), 86400))
    stop = threading.Event()
    quota_delay = 0

    def request_stop(signum, frame):
        print(f"Worker received signal {signum}; stopping after the current research cycle.", flush=True)
        stop.set()

    previous = {}
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            previous[sig] = signal.signal(sig, request_stop)
        except ValueError:
            previous = {}
            break

    cycles = 0
    try:
        _startup_ai_healthcheck()
        while not stop.is_set() and (max_cycles is None or cycles < max_cycles):
            cycles += 1
            print(f"Research cycle {cycles} starting; autonomous queue enabled.", flush=True)
            quota_limited = False
            try:
                result = hunt_fn()
                print(f"Research cycle {cycles} finished with status {result}.", flush=True)
            except Exception as exc:
                message = str(exc).lower()
                quota_limited = any(token in message for token in (
                    "rate limit", "quota", "resource_exhausted", "too many requests",
                    "http 429", "http_429", "daily limit",
                ))
                print(f"Research cycle {cycles} failed: {type(exc).__name__}.", flush=True)
            if max_cycles is not None and cycles >= max_cycles:
                break
            if quota_limited:
                quota_delay = _quota_backoff(quota_delay)
                wait_for = quota_delay
                print(f"Provider/API quota appears exhausted; worker remains alive and retries in {wait_for}s.", flush=True)
            else:
                quota_delay = 0
                wait_for = interval
            stop.wait(wait_for) if sleep_fn is time.sleep else sleep_fn(wait_for)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0
