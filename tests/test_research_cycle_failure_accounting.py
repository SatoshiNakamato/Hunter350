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
        # Production fix (8994b1c deployment): a PROCESSED cycle is progress
        # even when coverage is incomplete -- cursors advanced and findings
        # persisted -- so it is NOT a failure for backoff purposes.
        # Incompleteness stays visible via coverage_status/disposition.
        # Only non-PROCESSED statuses count as failed outcomes.
        self.assertFalse(_program_outcome_failed({
            "status": "PROCESSED", "disposition": "NO_REPORTABLE_FINDING",
            "coverage_status": "IN_SCOPE_COVERAGE_COMPLETE",
        }))
        self.assertFalse(_program_outcome_failed({
            "status": "PROCESSED", "disposition": "EVIDENCE_BACKED_FINDING",
            "coverage_status": "IN_SCOPE_COVERAGE_INCOMPLETE",
        }))
        self.assertFalse(_program_outcome_failed({
            "status": "PROCESSED", "disposition": "RESEARCH_INCOMPLETE_NO_CONCLUSION",
        }))
        self.assertTrue(_program_outcome_failed({"status": "RETRY_SCHEDULED"}))
        self.assertTrue(_program_outcome_failed(
            {"status": "RESEARCH_ERROR_PENDING"}))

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


class RetryWaitingDiagnosticsTests(unittest.TestCase):
    """Deferred cycles must identify the waiting program, deadline, and
    reason in structured logs — counts alone previously left operators
    with program_handle=none and no way to tell a legitimate backoff
    from a stuck selection. Diagnostics must not change eligibility."""

    def _run_hunt(self, memory, program, research_program=None, *, detailed=False):
        from hunter350 import autonomous

        programs = program if isinstance(program, list) else [program]
        patches = [
            patch.object(autonomous.research_memory, "ResearchMemory",
                         return_value=memory),
            patch.object(autonomous, "_queue_completed_program_notifications"),
            patch.object(autonomous, "refresh_public_poc_intelligence",
                         return_value={"status": "OK"}),
            patch("hunter350.research_tips.refresh_public_research_tips",
                  return_value={"status": "OK"}),
            patch("hunter350.email_outbox.deliver_pending", return_value={}),
            patch.object(autonomous, "_discover_program_inventory",
                         return_value=programs),
            patch.object(autonomous, "_research_eligible_programs",
                         return_value=programs),
            patch.object(autonomous, "_filter_completed_programs",
                         return_value=(programs, 0, 0)),
        ]
        if research_program is not None:
            patches.append(patch.object(
                autonomous, "_research_program", return_value=research_program))
        for started in patches:
            started.start()
        output = StringIO()
        try:
            with redirect_stdout(output):
                if detailed:
                    result = autonomous.run_autonomous_hunt_detailed()
                else:
                    result = autonomous.run_autonomous_hunt()
        finally:
            for started in reversed(patches):
                started.stop()
        events = []
        for line in output.getvalue().splitlines():
            if line.startswith("{"):
                try:
                    events.append(__import__("json").loads(line))
                except ValueError:
                    continue
        return result, events

    def test_deferred_retry_logs_identify_program_deadline_and_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            retry = memory.record_failure(
                {"handle": "hcaptcha"}, "IncompleteResearchCycle",
                base_delay_minutes=15, max_delay_minutes=15,
                diagnostic={
                    "stage": "research_cycle",
                    "error_class": "incomplete_research",
                    "exception_type": "IncompleteResearchCycle",
                    "error_at": "autonomous.py:999",
                    "http_status": 404,
                })
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            result, events = self._run_hunt(memory, program)
            # Behavior unchanged: deferred, deadline/attempts untouched.
            self.assertEqual(result, 2)
            row = memory.state["programs"]["hcaptcha"]
            self.assertEqual(row["retry_at"], retry["retry_at"])
            self.assertEqual(row["failure_attempts"], 1)
            waiting = [e for e in events if e.get("event") == "program_retry_waiting"]
            self.assertEqual(len(waiting), 1)
            event = waiting[0]
            self.assertEqual(event["program_handle"], "hcaptcha")
            self.assertEqual(event["retry_at"], retry["retry_at"])
            self.assertGreater(event["retry_after_seconds"], 0)
            self.assertEqual(event["failure_attempts"], 1)
            self.assertEqual(event["failure_stage"], "research_cycle")
            self.assertEqual(event["failure_error_class"], "incomplete_research")
            self.assertEqual(event["failure_exception_type"], "IncompleteResearchCycle")
            self.assertEqual(event["failure_error_at"], "autonomous.py:999")
            self.assertEqual(event["failure_http_status"], 404)
            deferred = next(
                e for e in events if e.get("event") == "research_cycle_deferred")
            self.assertEqual(deferred["retry_waiting_programs"], 1)
            self.assertEqual(deferred["retry_waiting_handles"], ["hcaptcha"])
            self.assertEqual(deferred["server_rate_limited_handles"], [])

    def test_detailed_hunt_reports_wakeup_at_earliest_deadline(self):
        # The worker must be able to schedule its next cycle at the actual
        # retry deadline instead of a fixed 300s recheck. Eligibility and
        # the deadline itself are unchanged; only the wake-up is reported.
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            retry = memory.record_failure(
                {"handle": "hcaptcha"}, "URLError",
                base_delay_minutes=15, max_delay_minutes=15)
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            result, _events = self._run_hunt(memory, program, detailed=True)
            code, next_wakeup = result
            self.assertEqual(code, 2)
            self.assertIsNotNone(next_wakeup)
            # Fifteen-minute deadline minus elapsed cycle time.
            self.assertGreater(next_wakeup, 800)
            self.assertLessEqual(next_wakeup, 900)
            row = memory.state["programs"]["hcaptcha"]
            self.assertEqual(row["retry_at"], retry["retry_at"])

    def test_detailed_hunt_rate_limit_wakeup_uses_rate_limit_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            until = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
            memory.state["programs"]["hcaptcha"] = {
                "rate_limit_until": until,
                "rate_limit_reason": "server_429",
                "last_status": "RATE_LIMITED",
            }
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            result, _events = self._run_hunt(memory, program, detailed=True)
            code, next_wakeup = result
            self.assertEqual(code, 2)
            self.assertIsNotNone(next_wakeup)
            self.assertGreater(next_wakeup, 500)
            self.assertLessEqual(next_wakeup, 600)

    def test_detailed_hunt_mixed_deadlines_wake_at_earliest(self):
        # With one retry-waiting and one rate-limited program, the
        # reported wake-up must be the earlier of the two deadlines so
        # neither eligibility change is discovered a fixed cycle late.
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_failure(
                {"handle": "hcaptcha"}, "URLError",
                base_delay_minutes=5, max_delay_minutes=5)
            until = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
            memory.state["programs"]["other"] = {
                "rate_limit_until": until,
                "rate_limit_reason": "server_429",
                "last_status": "RATE_LIMITED",
            }
            programs = [
                {"handle": "hcaptcha", "name": "hcaptcha"},
                {"handle": "other", "name": "other"},
            ]
            result, events = self._run_hunt(memory, programs, detailed=True)
            code, next_wakeup = result
            self.assertEqual(code, 2)
            # Earliest is the ~5-minute retry, not the 10-minute rate limit.
            self.assertGreater(next_wakeup, 200)
            self.assertLessEqual(next_wakeup, 300)
            retry_waiting = [e for e in events
                             if e.get("event") == "program_retry_waiting"]
            rate_waiting = [e for e in events
                            if e.get("event") == "program_rate_limited_waiting"]
            self.assertEqual([e["program_handle"] for e in retry_waiting],
                             ["hcaptcha"])
            self.assertEqual([e["program_handle"] for e in rate_waiting],
                             ["other"])

    def test_detailed_hunt_expired_deadline_is_due_without_wakeup(self):
        # An already-expired retry deadline must select the program in
        # this same cycle (prompt eligibility) and report no wake-up.
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_failure(
                {"handle": "hcaptcha"}, "URLError",
                base_delay_minutes=1, max_delay_minutes=1)
            memory.state["programs"]["hcaptcha"]["retry_at"] = (
                datetime.now(UTC) - timedelta(seconds=30)).isoformat()
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            outcome = {
                "status": "PROCESSED",
                "disposition": "NO_REPORTABLE_FINDING",
                "coverage_status": "IN_SCOPE_COVERAGE_COMPLETE",
                "target_requests": 0,
            }
            result, events = self._run_hunt(
                memory, program, research_program=outcome, detailed=True)
            self.assertEqual(result, (0, None))
            started = [e for e in events
                       if e.get("event") == "program_research_started"]
            self.assertEqual([e["program_handle"] for e in started],
                             ["hcaptcha"])

    def test_deferred_rate_limit_logs_identify_program(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            until = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
            memory.state["programs"]["hcaptcha"] = {
                "rate_limit_until": until,
                "rate_limit_reason": "server_429",
                "last_status": "RATE_LIMITED",
            }
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            result, events = self._run_hunt(memory, program)
            self.assertEqual(result, 2)
            waiting = [e for e in events
                       if e.get("event") == "program_rate_limited_waiting"]
            self.assertEqual(len(waiting), 1)
            self.assertEqual(waiting[0]["program_handle"], "hcaptcha")
            self.assertEqual(waiting[0]["rate_limit_until"], until)
            self.assertEqual(waiting[0]["rate_limit_reason"], "server_429")
            self.assertGreater(waiting[0]["retry_after_seconds"], 0)
            self.assertFalse(
                [e for e in events if e.get("event") == "program_retry_waiting"])
            deferred = next(
                e for e in events if e.get("event") == "research_cycle_deferred")
            self.assertEqual(deferred["server_rate_limited_handles"], ["hcaptcha"])
            self.assertEqual(deferred["retry_waiting_handles"], [])

    def test_due_program_emits_no_waiting_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            outcome = {
                "status": "PROCESSED",
                "disposition": "NO_REPORTABLE_FINDING",
                "coverage_status": "IN_SCOPE_COVERAGE_COMPLETE",
                "target_requests": 0,
            }
            result, events = self._run_hunt(
                memory, program, research_program=outcome)
            self.assertEqual(result, 0)
            self.assertFalse(
                [e for e in events if e.get("event") in {
                    "program_retry_waiting", "program_rate_limited_waiting"}])

    def test_malformed_retry_at_remains_due_without_waiting_event(self):
        # Fail-open eligibility for malformed persisted state is unchanged:
        # an unparseable retry_at must not strand an otherwise due program.
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.state["programs"]["hcaptcha"] = {
                "retry_at": "not-a-timestamp",
                "failure_attempts": "bogus",
                "last_status": "RESEARCH_ERROR_URLError",
            }
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            outcome = {
                "status": "PROCESSED",
                "disposition": "NO_REPORTABLE_FINDING",
                "coverage_status": "IN_SCOPE_COVERAGE_COMPLETE",
                "target_requests": 0,
            }
            result, events = self._run_hunt(
                memory, program, research_program=outcome)
            self.assertEqual(result, 0)
            self.assertFalse(
                [e for e in events if e.get("event") == "program_retry_waiting"])
