"""Continuous worker scheduling and quota-backoff regression tests."""
import os
import unittest
from unittest.mock import patch

from hunter350 import worker


class WorkerTests(unittest.TestCase):
    def _healthchecks(self):
        return (
            patch("hunter350.worker._startup_ai_healthcheck"),
            patch("hunter350.worker._startup_vault_healthcheck"),
        )

    def test_worker_runs_multiple_cycles_and_waits_between_them(self):
        sleeps = []
        hunt = []
        with self._healthchecks()[0], self._healthchecks()[1]:
            result = worker.run_worker(
                interval_seconds=60, max_cycles=3,
                sleep_fn=sleeps.append,
                hunt_fn=lambda: hunt.append("cycle") or 0,
            )
        self.assertEqual(result, 0)
        self.assertEqual(len(hunt), 3)
        self.assertEqual(sleeps, [60, 60])

    def test_quota_exception_keeps_worker_alive_and_uses_backoff(self):
        sleeps = []
        attempts = []
        def hunt():
            attempts.append(len(attempts) + 1)
            if len(attempts) == 1:
                raise RuntimeError("HTTP 429 quota exhausted")
            return 0
        with self._healthchecks()[0], self._healthchecks()[1]:
            result = worker.run_worker(
                interval_seconds=60, max_cycles=2,
                sleep_fn=sleeps.append, hunt_fn=hunt,
            )
        self.assertEqual(result, 0)
        self.assertEqual(attempts, [1, 2])
        self.assertEqual(sleeps, [3600])

    def test_quota_backoff_is_exponential_and_capped(self):
        self.assertEqual(worker._quota_backoff(0), 3600)
        self.assertEqual(worker._quota_backoff(3600), 7200)
        with patch.dict(os.environ, {"HUNTER350_QUOTA_MAX_BACKOFF_SECONDS": "5400"}):
            self.assertEqual(worker._quota_backoff(3600), 5400)

    def test_invalid_quota_backoff_setting_uses_safe_default(self):
        with patch.dict(os.environ, {"HUNTER350_QUOTA_MAX_BACKOFF_SECONDS": "not-a-number"}):
            self.assertEqual(worker._quota_backoff(3600), 7200)

    def test_worker_interval_is_clamped(self):
        self.assertEqual(worker._interval_seconds(), 60)
        with patch.dict(os.environ, {"HUNTER350_WORKER_INTERVAL_SECONDS": "999999"}):
            self.assertEqual(worker._interval_seconds(), 86400)
        with patch.dict(os.environ, {"HUNTER350_WORKER_INTERVAL_SECONDS": "bad"}):
            with self.assertRaises(ValueError):
                worker._interval_seconds()


if __name__ == "__main__":
    unittest.main()
