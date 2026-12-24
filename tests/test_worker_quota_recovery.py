"""Regression tests for the long-running worker's quota recovery."""
import unittest
from unittest.mock import patch

from hunter350 import worker


class WorkerQuotaRecoveryTests(unittest.TestCase):
    def _run(self, outcomes, *, max_backoff="86400"):
        waits = []
        sequence = iter(outcomes)

        def hunt():
            outcome = next(sequence)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        with patch.object(worker, "_startup_ai_healthcheck"), \
             patch.object(worker, "_startup_vault_healthcheck"), \
             patch.object(worker, "_startup_browser_healthcheck"), \
             patch.object(worker, "_startup_notification_healthcheck"), \
             patch.object(worker, "_heartbeat_loop"), \
             patch.dict("os.environ", {"HUNTER350_QUOTA_MAX_BACKOFF_SECONDS": max_backoff}):
            result = worker.run_worker(
                max_cycles=len(outcomes),
                sleep_fn=waits.append,
                hunt_fn=hunt,
            )
        return result, waits

    def test_quota_failure_uses_exponential_backoff_and_worker_continues(self):
        result, waits = self._run([
            RuntimeError("HTTP 429 rate limit exceeded"),
            RuntimeError("RESOURCE_EXHAUSTED daily quota"),
            0,
        ])
        self.assertEqual(result, 0)
        self.assertEqual(waits, [60, 120])

    def test_quota_backoff_respects_configured_ceiling(self):
        result, waits = self._run([
            RuntimeError("provider quota exhausted"),
            RuntimeError("provider quota exhausted"),
            0,
        ], max_backoff="75")
        self.assertEqual(result, 0)
        self.assertEqual(waits, [60, 75])

    def test_non_quota_failure_resets_backoff_and_uses_scheduler_yield(self):
        result, waits = self._run([
            RuntimeError("temporary parser failure"),
            RuntimeError("HTTP 429 too many requests"),
            0,
        ])
        self.assertEqual(result, 0)
        self.assertEqual(waits, [60, 60])

    def test_research_memory_failure_uses_exponential_backoff(self):
        result, waits = self._run([
            worker.ResearchMemoryError("both research snapshots are unreadable"),
            worker.ResearchMemoryError("both research snapshots are unreadable"),
            0,
        ])
        self.assertEqual(result, 0)
        self.assertEqual(waits, [60, 120])

    def test_quota_classifier_does_not_match_unrelated_errors(self):
        self.assertTrue(worker._is_quota_limited(RuntimeError("HTTP 429")))
        self.assertTrue(worker._is_quota_limited(RuntimeError("LEBREL_DAILY_TEXT_LIMIT_REACHED")))
        self.assertFalse(worker._is_quota_limited(RuntimeError("invalid response schema")))


if __name__ == "__main__":
    unittest.main()
