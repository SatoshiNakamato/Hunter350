"""Regression tests for terminal program coverage and one-shot no-findings alerts."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import autonomous
from hunter350.research_memory import ResearchMemory


class CompletedProgramNotificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.memory = ResearchMemory(str(Path(self.temp.name) / "research.json"))
        self.program = {
            "handle": "wickr",
            "name": "Wickr",
            "url": "https://example.com/security",
            "policy": "Automated scanning allowed.",
        }
        self.policy_digest = autonomous._program_policy_digest(self.program)

    def tearDown(self):
        self.temp.cleanup()

    def _complete(self, **overrides):
        details = {
            "policy_digest": self.policy_digest,
            "scope_digest": "scope-v1",
            "disposition": "NO_REPORTABLE_FINDING",
            "coverage_status": "IN_SCOPE_COVERAGE_COMPLETE",
            "program_name": "Wickr",
            "program_url": "https://example.com/security",
            "eligible_targets": 2,
            "validated_reports": 0,
            "no_findings": True,
            "scope_checked_epoch": 1000,
        }
        details.update(overrides)
        return self.memory.mark_program_completed("wickr", details)

    def test_completed_program_is_skipped_without_rechecking_scope_inside_interval(self):
        self._complete(scope_checked_epoch=10_000)
        with patch.object(autonomous, "_current_program_scope_digest") as scope:
            active, completed, deferred = autonomous._filter_completed_programs(
                self.memory, [self.program], now=10_001,
            )
        self.assertEqual(active, [])
        self.assertEqual(completed, 1)
        self.assertEqual(deferred, 0)
        scope.assert_not_called()

    def test_policy_change_reopens_completed_program_immediately(self):
        self._complete()
        changed = {**self.program, "policy": "Manual testing only."}
        active, completed, deferred = autonomous._filter_completed_programs(
            self.memory, [changed], now=1001,
        )
        self.assertEqual(active, [changed])
        self.assertEqual(completed, 0)
        self.assertEqual(deferred, 0)
        self.assertEqual(self.memory.program_completion("wickr"), {})

    def test_scope_change_reopens_completed_program(self):
        self._complete(scope_checked_epoch=1)
        with patch.object(autonomous, "_current_program_scope_digest", return_value="scope-v2"):
            active, completed, deferred = autonomous._filter_completed_programs(
                self.memory, [self.program], now=1 + 21600,
            )
        self.assertEqual(active, [self.program])
        self.assertEqual(completed, 0)
        self.assertEqual(deferred, 0)

    def test_failed_scope_refresh_does_not_repeat_target_research(self):
        self._complete(scope_checked_epoch=1)
        with patch.object(
            autonomous, "_current_program_scope_digest",
            side_effect=RuntimeError("Manual library unavailable"),
        ):
            active, completed, deferred = autonomous._filter_completed_programs(
                self.memory, [self.program], now=1 + 21600,
            )
        self.assertEqual(active, [])
        self.assertEqual(completed, 0)
        self.assertEqual(deferred, 1)
        self.assertTrue(self.memory.program_completion("wickr"))

    def test_no_findings_notification_is_queued_once_and_requests_next_program(self):
        self._complete()
        with patch("hunter350.email_outbox.enqueue_report", return_value="outbox-key") as enqueue:
            first = autonomous._queue_completed_program_notifications(self.memory)
            second = autonomous._queue_completed_program_notifications(self.memory)
        self.assertEqual(first, 1)
        self.assertEqual(second, 0)
        enqueue.assert_called_once()
        subject, body = enqueue.call_args.args
        self.assertIn("No reportable bugs found", subject)
        self.assertIn("Add another enabled program folder under programs/", body)
        self.assertEqual(self.memory.program_completion("wickr")["notification_key"], "outbox-key")

    def test_program_with_findings_does_not_receive_no_findings_email(self):
        self._complete(
            no_findings=False, disposition="EVIDENCE_BACKED_FINDING", validated_reports=1,
        )
        with patch("hunter350.email_outbox.enqueue_report") as enqueue:
            queued = autonomous._queue_completed_program_notifications(self.memory)
        self.assertEqual(queued, 0)
        enqueue.assert_not_called()

    def test_completion_state_survives_memory_reload(self):
        self._complete()
        reloaded = ResearchMemory(str(Path(self.temp.name) / "research.json"))
        self.assertEqual(reloaded.program_completion("wickr")["scope_digest"], "scope-v1")
        self.assertEqual(reloaded.program_completion("wickr")["no_findings"], True)


if __name__ == "__main__":
    unittest.main()
