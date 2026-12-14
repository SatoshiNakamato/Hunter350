"""Regression tests for resilient runtime-health environment parsing."""
import json
import tempfile
import unittest
from pathlib import Path

from unittest.mock import patch
from hunter350.runtime_health import (
    _cycle_progress_status,
    _health_cycle_max_age_seconds,
    _health_max_age_seconds,
)


class RuntimeHealthEnvironmentTests(unittest.TestCase):
    def test_malformed_value_uses_default(self):
        self.assertEqual(_health_max_age_seconds("not-an-integer"), 180)
        self.assertEqual(_health_max_age_seconds(None), 180)

    def test_value_is_clamped_to_supported_range(self):
        self.assertEqual(_health_max_age_seconds("-10"), 120)
        self.assertEqual(_health_max_age_seconds("99999"), 3600)
        self.assertEqual(_health_max_age_seconds("240"), 240)

    def test_running_cycle_stale_detection_and_idle_backoff(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "progress.json"
            path.write_text(json.dumps({"phase": "RUNNING", "cycle": 4, "updated_at": 900}))
            with patch.dict("os.environ", {"HUNTER350_CYCLE_MAX_AGE_SECONDS": "120"}):
                stale = _cycle_progress_status(path, now=1100)
                self.assertFalse(stale["valid"])
                self.assertTrue(stale["stalled"])
                path.write_text(json.dumps({"phase": "IDLE", "cycle": 4, "updated_at": 1}))
                idle = _cycle_progress_status(path, now=1100)
                self.assertTrue(idle["valid"])
                self.assertEqual(idle["phase"], "IDLE")

    def test_cycle_age_threshold_is_clamped(self):
        self.assertEqual(_health_cycle_max_age_seconds("-1"), 120)
        self.assertEqual(_health_cycle_max_age_seconds("99999"), 7200)
        self.assertEqual(_health_cycle_max_age_seconds("600"), 600)

    def test_symlink_cycle_progress_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target.json"
            link = Path(directory) / "link.json"
            target.write_text(json.dumps({"phase": "IDLE", "cycle": 1, "updated_at": 100}))
            link.symlink_to(target)
            self.assertFalse(_cycle_progress_status(link, now=101)["valid"])


if __name__ == "__main__":
    unittest.main()
