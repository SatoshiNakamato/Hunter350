import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.chain_executor import execute_chain_revalidation
from hunter350.research_memory import ResearchMemory


class GranularRateLimitTests(unittest.TestCase):
    def test_rate_limit_isolated_by_program_phase_origin_and_scope_asset(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "state.json"))
            memory.set_work_rate_limit(
                "program-a", "live_validation", 300, "HTTP_429",
                asset="https://api.example.test/users", scope_reference="scope-a",
            )
            self.assertTrue(memory.work_rate_limited(
                "program-a", "live_validation",
                asset="https://api.example.test/orders", scope_reference="scope-a",
            ))
            self.assertTrue(memory.work_rate_limited(
                "program-a", "live_validation",
                asset="https://other.example.test/users", scope_reference="scope-a",
            ) is False)
            self.assertTrue(memory.work_rate_limited(
                "program-a", "browser_recon",
                asset="https://api.example.test/users", scope_reference="scope-a",
            ) is False)
            self.assertTrue(memory.work_rate_limited(
                "program-b", "live_validation",
                asset="https://api.example.test/users", scope_reference="scope-a",
            ) is False)
            restarted = ResearchMemory(str(Path(directory) / "state.json"))
            self.assertTrue(restarted.work_rate_limited(
                "program-a", "live_validation",
                asset="https://api.example.test/users", scope_reference="scope-a",
            ))

    def test_chain_executor_skips_limited_component_but_processes_other_components(self):
        calls = []
        components = [
            {"endpoint": "https://api.example.test/blocked", "scope_reference": "scope-a",
             "class": "idor", "severity": "medium"},
            {"endpoint": "https://api.example.test/available", "scope_reference": "scope-a",
             "class": "authorization", "severity": "medium"},
        ]
        def checker(url, scope):
            return url.endswith("/blocked")
        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory["observations"][0]["url"])
            return {"status": "CHECKS_COMPLETED", "checks_run": 1,
                    "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}], "coverage_complete": True}
        result = execute_chain_revalidation(
            {"handle": "program-a"}, [], validator,
            component_inventory=components, rate_limit_checker=checker,
        )
        self.assertEqual(calls, ["https://api.example.test/available"])
        self.assertEqual(result["components_processed"], 2)
        self.assertEqual(result["components_revalidated"], 1)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["pending_components"][0]["status"],
                         "DEFERRED_ASSET_RATE_LIMIT")

    def test_healthcheck_requires_fresh_heartbeat_and_persistent_volume(self):
        from hunter350 import runtime_health
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "worker.heartbeat"
            heartbeat.touch()
            with patch.dict(os.environ, {"HUNTER350_WORKER_HEARTBEAT": str(heartbeat)}), \
                 patch.object(runtime_health, "_persistent_storage_status",
                              return_value={"ready": True, "mount_active": True}):
                with patch.object(runtime_health, "HEARTBEAT", heartbeat):
                    self.assertEqual(runtime_health.health_status()["status"], "HEALTHY")
                    os.utime(heartbeat, (time.time() - 600, time.time() - 600))
                    self.assertEqual(runtime_health.health_status()["status"], "UNHEALTHY")


    def test_worker_starts_and_stops_heartbeat_thread(self):
        from hunter350 import worker
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "worker.heartbeat"
            with patch.dict(os.environ, {"HUNTER350_WORKER_HEARTBEAT": str(heartbeat)}), \
                 patch.object(worker, "_startup_ai_healthcheck"), \
                 patch.object(worker, "_startup_vault_healthcheck"), \
                 patch.object(worker, "_startup_browser_healthcheck"), \
                 patch.object(worker, "_startup_notification_healthcheck"):
                self.assertEqual(worker.run_worker(max_cycles=1, hunt_fn=lambda: 0), 0)
            self.assertTrue(heartbeat.exists())

    def test_worker_scheduler_uses_bounded_environment_interval(self):
        from hunter350.worker import _interval_seconds
        with patch.dict(os.environ, {"HUNTER350_WORKER_INTERVAL_SECONDS": "60"}):
            self.assertEqual(_interval_seconds(), 60)
        with patch.dict(os.environ, {"HUNTER350_WORKER_INTERVAL_SECONDS": "3600"}):
            self.assertEqual(_interval_seconds(), 300)
        with patch.dict(os.environ, {"HUNTER350_WORKER_INTERVAL_SECONDS": "1"}):
            self.assertEqual(_interval_seconds(), 30)


if __name__ == "__main__":
    unittest.main()
