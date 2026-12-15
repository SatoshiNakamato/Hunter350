"""Regression tests for resilient runtime-health environment parsing."""
import unittest

from hunter350.runtime_health import (
    _health_max_age_seconds,
    _worker_cycle_yield_seconds,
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


if __name__ == "__main__":
    unittest.main()
