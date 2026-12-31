"""Failure status and retry scheduling must not imply successful coverage."""
from __future__ import annotations

import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from hunter350.autonomous import _program_outcome_failed, _select_due_programs
from hunter350.research_memory import ResearchMemory


class ResearchCycleFailureAccountingTests(unittest.TestCase):
    def test_cycle_outcomes_distinguish_complete_incomplete_and_failed(self):
        self.assertFalse(_program_outcome_failed({
            "status": "PROCESSED", "disposition": "NO_REPORTABLE_FINDING",
            "coverage_status": "IN_SCOPE_COVERAGE_COMPLETE",
        }))
        self.assertTrue(_program_outcome_failed({
            "status": "PROCESSED", "disposition": "EVIDENCE_BACKED_FINDING",
            "coverage_status": "IN_SCOPE_COVERAGE_INCOMPLETE",
        }))
        self.assertTrue(_program_outcome_failed({
            "status": "PROCESSED", "disposition": "RESEARCH_INCOMPLETE_NO_CONCLUSION",
        }))
        self.assertTrue(_program_outcome_failed({"status": "RETRY_SCHEDULED"}))

    def test_incomplete_cycle_preserves_failure_count_for_exponential_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "hcaptcha"}
            first = memory.record_failure(program, "URLError", base_delay_minutes=1,
                                          max_delay_minutes=15)
            memory.record_program(program, "EVIDENCE_BACKED_FINDING", 2,
                                  preserve_failure_backoff=True)
            second = memory.record_failure(program, "IncompleteResearchCycle",
                                           base_delay_minutes=1, max_delay_minutes=15)
            self.assertEqual(first["failure_attempts"], 1)
            self.assertEqual(second["failure_attempts"], 2)
            self.assertEqual(second["retry_after_minutes"], 2)

    def test_worker_cycle_is_deferred_without_revisiting_program_before_retry(self):
        from hunter350 import autonomous

        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_failure({"handle": "hcaptcha"}, "URLError",
                                  base_delay_minutes=15, max_delay_minutes=15)
            output = StringIO()
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            with (
                patch.object(autonomous.research_memory, "ResearchMemory", return_value=memory),
                patch.object(autonomous, "_queue_completed_program_notifications"),
                patch.object(autonomous, "refresh_public_poc_intelligence", return_value={"status": "OK"}),
                patch("hunter350.research_tips.refresh_public_research_tips", return_value={"status": "OK"}),
                patch("hunter350.email_outbox.deliver_pending", return_value={}),
                patch.object(autonomous, "_discover_program_inventory", return_value=[program]),
                patch.object(autonomous, "_research_eligible_programs", return_value=[program]),
                patch.object(autonomous, "_filter_completed_programs", return_value=([program], 0, 0)),
                redirect_stdout(output),
            ):
                result = autonomous.run_autonomous_hunt()
            self.assertEqual(result, 2)
            self.assertTrue(memory.program_retry_info("hcaptcha")["retry_pending"])
            self.assertFalse(memory.program_completion("hcaptcha"))
            self.assertIn('"event":"research_cycle_deferred"', output.getvalue())

    def test_recorded_failure_is_held_until_retry_deadline_then_due_again(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_failure({"handle": "hcaptcha"}, "URLError", base_delay_minutes=1,
                                 max_delay_minutes=1)
            self.assertTrue(memory.program_retry_info("hcaptcha")["retry_pending"])
            programs = [{"handle": "hcaptcha"}, {"handle": "another"}]
            selected, due, _ = _select_due_programs(memory, programs)
            self.assertEqual([row["handle"] for row in due], ["another"])
            self.assertEqual(selected, due[:1])
            retry_at = memory.program_retry_info("hcaptcha")
            expired = memory.program_retry_info("hcaptcha", now=time.time() + 120)
            self.assertFalse(expired["retry_pending"])
            memory.state["programs"]["hcaptcha"]["retry_at"] = (
                datetime.now(UTC) - timedelta(seconds=1)
            ).isoformat()
            selected, due, _ = _select_due_programs(memory, programs)
            self.assertEqual({row["handle"] for row in due}, {"hcaptcha", "another"})
            self.assertEqual(retry_at["retry_after_seconds"] > 0, True)


if __name__ == "__main__":
    unittest.main()
