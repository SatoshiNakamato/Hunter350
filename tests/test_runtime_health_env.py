"""Regression tests for resilient runtime-health environment parsing."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.runtime_health import (
    _health_max_age_seconds,
    _worker_cycle_yield_seconds,
    health_status,
)


class RuntimeHealthEnvironmentTests(unittest.TestCase):
    def test_malformed_value_uses_default(self):
        self.assertEqual(_health_max_age_seconds("not-an-integer"), 180)
        self.assertEqual(_health_max_age_seconds(None), 180)

    def test_value_is_clamped_to_supported_range(self):
        self.assertEqual(_health_max_age_seconds("-10"), 120)
        self.assertEqual(_health_max_age_seconds("99999"), 3600)
        self.assertEqual(_health_max_age_seconds("240"), 240)

    def test_worker_interval_matches_runtime_scheduler_bounds(self):
        self.assertEqual(_worker_cycle_yield_seconds("not-an-integer"), 60)
        self.assertEqual(_worker_cycle_yield_seconds("1"), 30)
        self.assertEqual(_worker_cycle_yield_seconds("600"), 300)
        self.assertEqual(_worker_cycle_yield_seconds("90"), 90)

    def test_legacy_global_approval_flag_cannot_report_worker_as_paused(self):
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = Path(directory) / "worker.heartbeat"
            heartbeat.touch()
            with (
                patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}),
                patch("hunter350.runtime_health.HEARTBEAT", heartbeat),
                patch("hunter350.research_memory.ResearchMemory.storage_status",
                      return_value={"ready": True, "data_mount_active": True}),
            ):
                status = health_status()
        self.assertTrue(status["autonomous_research_enabled"])
        self.assertEqual(status["autonomous_research_state"], "ENABLED")
        self.assertEqual(status["program_policy_gate"], "RECHECKED_BEFORE_ACTIVE_RESEARCH")


if __name__ == "__main__":
    unittest.main()
