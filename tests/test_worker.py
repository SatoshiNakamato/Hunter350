"""Regression tests for continuous worker lifecycle and startup resilience."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import worker


class WorkerLifecycleTests(unittest.TestCase):
    def test_startup_diagnostic_failure_does_not_skip_later_checks(self):
        calls = []

        def fail():
            calls.append("ai")
            raise RuntimeError("diagnostic failed")

        def record(name):
            def run():
                calls.append(name)
            return run

        with (
            patch.object(worker, "_startup_ai_healthcheck", side_effect=fail),
            patch.object(worker, "_startup_vault_healthcheck", side_effect=record("vault")),
            patch.object(worker, "_startup_browser_healthcheck", side_effect=record("browser")),
            patch.object(worker, "_startup_notification_healthcheck", side_effect=record("notifications")),
        ):
            worker._run_startup_checks()

        self.assertEqual(calls, ["ai", "vault", "browser", "notifications"])

    def test_worker_continues_after_non_quota_cycle_exception(self):
        calls = []

        def hunt():
            calls.append("cycle")
            if len(calls) == 1:
                raise RuntimeError("temporary internal failure")
            return 0

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks"),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {"HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat")}),
        ):
            result = worker.run_worker(
                max_cycles=2,
                sleep_fn=lambda _seconds: None,
                hunt_fn=hunt,
            )
            progress = Path(directory) / "worker-cycle.json"
            progress_phase = json.loads(progress.read_text())["phase"]

        self.assertEqual(result, 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(progress_phase, "IDLE")

    def test_explicit_scheduler_interval_cannot_create_long_idle_gap(self):
        waits = []

        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(worker, "_run_startup_checks"),
            patch.object(worker, "_heartbeat_loop", side_effect=lambda stop: stop.wait()),
            patch.dict("os.environ", {"HUNTER350_WORKER_HEARTBEAT": str(Path(directory) / "heartbeat")}),
        ):
            worker.run_worker(
                interval_seconds=86400,
                max_cycles=2,
                sleep_fn=waits.append,
                hunt_fn=lambda: 0,
            )

        self.assertEqual(waits, [5])

    def test_runtime_identity_covers_security_critical_modules(self):
        seen = []
        original = Path.read_bytes

        def tracked_read(path):
            seen.append(path.name)
            return original(path)

        with patch.object(Path, "read_bytes", tracked_read):
            identity = worker._runtime_build_identity()

        self.assertEqual(len(identity["source_sha256"]), 64)
        self.assertTrue({
            "scope.py", "scope_guard.py", "asset_workflows.py", "capability_audit.py",
            "evidence_provenance.py", "nuclei_runner.py", "wildcard_discovery.py",
            "upstream_tools.py", "safe_http.py", "surface.py", "hackerone.py",
            "autonomous_validation.py", "research_knowledge.py",
        }.issubset(set(seen)))

    def test_default_scheduler_yield_is_one_second(self):
        self.assertEqual(worker._interval_seconds(), 1)


if __name__ == "__main__":
    unittest.main()
