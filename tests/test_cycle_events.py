"""Durable research-cycle event trail: emission, redaction, rotation.

The trail is diagnostic-only: these tests also pin that selection and
retry behavior are unchanged (deferred cycles still return 2, researched
cycles still drive the existing outcome/retry accounting).
"""
from __future__ import annotations

import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from hunter350 import cycle_events
from hunter350.cycle_events import (
    append_cycle_event,
    cycle_events_path,
    read_cycle_events,
)
from hunter350.research_memory import ResearchMemory


class CycleEventTrailUnitTests(unittest.TestCase):
    def test_append_and_read_roundtrip_with_cycle_id(self):
        from hunter350.log_context import set_fields

        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            set_fields(cycle_id="boot-1:000003")
            try:
                self.assertTrue(append_cycle_event(
                    state, "program_deferred", handle="hcaptcha",
                    defer_reason="RETRY_WAITING", retry_after_seconds=240))
            finally:
                set_fields(cycle_id="")
            events = read_cycle_events(state)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["event"], "program_deferred")
            self.assertEqual(events[0]["cycle_id"], "boot-1:000003")
            self.assertEqual(events[0]["handle"], "hcaptcha")
            self.assertEqual(events[0]["retry_after_seconds"], 240)
            self.assertIn("ts", events[0])

    def test_corrupt_and_partial_lines_are_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            self.assertTrue(append_cycle_event(state, "cycle_started"))
            path = cycle_events_path(state)
            with path.open("a", encoding="utf-8") as stream:
                stream.write("not json\n")
                stream.write('{"event": "truncated", "handl')
                stream.write("\n")
                stream.write('["not", "a", "dict"]\n')
            self.assertTrue(append_cycle_event(
                state, "cycle_finished", outcome="IDLE"))
            events = read_cycle_events(state)
            self.assertEqual(
                [row["event"] for row in events],
                ["cycle_started", "cycle_finished"],
            )

    def test_rotation_bounds_storage_and_keeps_latest(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            with patch.object(cycle_events, "MAX_CYCLE_EVENT_BYTES", 1200), \
                 patch.object(cycle_events, "ROTATED_KEEP_BYTES", 600):
                for sequence in range(40):
                    self.assertTrue(append_cycle_event(
                        state, "program_selection_evaluated",
                        handle="hcaptcha", sequence_number=sequence))
            path = cycle_events_path(state)
            self.assertLessEqual(path.stat().st_size, 600 + 200)
            events = read_cycle_events(state)
            self.assertTrue(events)
            self.assertEqual(events[-1]["sequence_number"], 39)
            self.assertNotIn(0, [row.get("sequence_number") for row in events])

    def test_sensitive_values_are_redacted_and_non_scalars_dropped(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            self.assertTrue(append_cycle_event(
                state, "program_deferred", handle="hcaptcha",
                link="https://example.com/callback?token=abc123",
                email="operator@example.com",
                note="Bearer xyzsecretvalue",
                payload={"nested": "secret"},
                items=["a"],
                missing=None,
            ))
            text = cycle_events_path(state).read_text(encoding="utf-8")
            self.assertNotIn("abc123", text)
            self.assertNotIn("xyzsecretvalue", text)
            self.assertNotIn("operator@example.com", text)
            self.assertNotIn("example.com/callback", text)
            events = read_cycle_events(state)
            self.assertEqual(events[0]["handle"], "hcaptcha")
            self.assertNotIn("payload", events[0])
            self.assertNotIn("items", events[0])
            self.assertNotIn("missing", events[0])

    def test_storage_failure_never_raises_and_failure_journal_survives(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            # Force trail writes to fail: the trail path is a directory.
            cycle_events_path(state).mkdir()
            self.assertFalse(memory.append_cycle_event("cycle_started"))
            retry = memory.record_failure(
                {"handle": "hcaptcha"}, "IncompleteResearchCycle",
                base_delay_minutes=1, max_delay_minutes=15)
            self.assertEqual(retry["failure_attempts"], 1)
            self.assertTrue(memory.program_retry_info("hcaptcha")["retry_pending"])
            self.assertTrue(
                Path(str(state) + ".failure-journal.jsonl").is_file())

    def test_record_failure_emits_retry_scheduled_with_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            retry = memory.record_failure(
                {"handle": "hcaptcha"}, "IncompleteResearchCycle",
                base_delay_minutes=1, max_delay_minutes=15,
                diagnostic={
                    "stage": "research_cycle",
                    "error_class": "incomplete_research",
                    "exception_type": "IncompleteResearchCycle",
                    "detail": "see https://example.com/x?token=abc123",
                    "http_status": 404,
                })
            events = read_cycle_events(state)
            self.assertEqual([row["event"] for row in events], ["retry_scheduled"])
            event = events[0]
            self.assertEqual(event["handle"], "hcaptcha")
            self.assertEqual(event["failure_attempts"], 1)
            self.assertEqual(event["retry_at"], retry["retry_at"])
            self.assertEqual(event["retry_after_minutes"], 1)
            self.assertEqual(event["failure_stage"], "research_cycle")
            self.assertEqual(event["failure_http_status"], 404)
            self.assertNotIn("abc123", cycle_events_path(state).read_text())


class CycleEventTrailHuntTests(unittest.TestCase):
    """Hunt-level emission using the established patch points."""

    def _run_hunt(self, memory, program, research_program=None):
        from hunter350 import autonomous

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
                         return_value=[program]),
            patch.object(autonomous, "_research_eligible_programs",
                         return_value=[program]),
            patch.object(autonomous, "_filter_completed_programs",
                         return_value=([program], 0, 0)),
        ]
        if research_program is not None:
            patches.append(patch.object(
                autonomous, "_research_program", return_value=research_program))
        for started in patches:
            started.start()
        try:
            with redirect_stdout(StringIO()):
                return autonomous.run_autonomous_hunt()
        finally:
            for started in reversed(patches):
                started.stop()

    def _events_since_cycle_start(self, state):
        events = read_cycle_events(state)
        for index, row in enumerate(events):
            if row.get("event") == "cycle_started":
                return events[index:]
        return events

    def test_deferred_retry_records_actual_reason_and_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            retry = memory.record_failure(
                {"handle": "hcaptcha"}, "URLError",
                base_delay_minutes=15, max_delay_minutes=15)
            cycle_events_path(state).unlink(missing_ok=True)
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            result = self._run_hunt(memory, program)
            # Existing behavior unchanged: deferred, still retry-pending.
            self.assertEqual(result, 2)
            self.assertTrue(memory.program_retry_info("hcaptcha")["retry_pending"])
            events = self._events_since_cycle_start(state)
            self.assertEqual(
                [row["event"] for row in events],
                ["cycle_started", "program_selection_evaluated",
                 "program_deferred", "cycle_finished"],
            )
            evaluated, deferred, finished = events[1], events[2], events[3]
            self.assertEqual(evaluated["handle"], "hcaptcha")
            self.assertEqual(evaluated["decision"], "RETRY_WAITING")
            self.assertEqual(evaluated["retry_at"], retry["retry_at"])
            self.assertGreater(evaluated["retry_after_seconds"], 0)
            self.assertEqual(deferred["handle"], "hcaptcha")
            self.assertEqual(deferred["defer_reason"], "RETRY_WAITING")
            self.assertEqual(deferred["retry_at"], retry["retry_at"])
            self.assertEqual(finished["outcome"], "DEFERRED")
            self.assertEqual(finished["exit_code"], 2)
            self.assertFalse(any(
                row["event"] in {"program_selected", "program_research_started"}
                for row in events))

    def test_deferred_rate_limit_records_rate_limit_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            until = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
            memory.state["programs"]["hcaptcha"] = {
                "rate_limit_until": until,
                "rate_limit_reason": "server_429",
                "last_status": "RATE_LIMITED",
            }
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            result = self._run_hunt(memory, program)
            self.assertEqual(result, 2)
            events = self._events_since_cycle_start(state)
            evaluated = next(
                row for row in events if row["event"] == "program_selection_evaluated")
            deferred = next(
                row for row in events if row["event"] == "program_deferred")
            self.assertEqual(evaluated["decision"], "SERVER_RATE_LIMITED")
            self.assertEqual(evaluated["rate_limit_until"], until)
            self.assertEqual(deferred["defer_reason"], "SERVER_RATE_LIMITED")
            self.assertEqual(deferred["rate_limit_reason"], "server_429")

    def test_started_and_finished_reconstruct_from_events(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            outcome = {
                "status": "PROCESSED",
                "disposition": "NO_REPORTABLE_FINDING",
                "coverage_status": "IN_SCOPE_COVERAGE_COMPLETE",
                "target_requests": 0,
            }
            result = self._run_hunt(memory, program, research_program=outcome)
            self.assertEqual(result, 0)
            events = self._events_since_cycle_start(state)
            self.assertEqual(
                [row["event"] for row in events],
                ["cycle_started", "program_selection_evaluated",
                 "program_selected", "program_research_started",
                 "program_research_finished", "cycle_finished"],
            )
            self.assertEqual(events[1]["decision"], "DUE")
            for row in events[2:5]:
                self.assertEqual(row["handle"], "hcaptcha")
            self.assertEqual(events[4]["status"], "PROCESSED")
            self.assertIn("duration_seconds", events[4])
            self.assertEqual(events[5]["outcome"], "SUCCEEDED")

    def test_failed_research_records_outcome_and_retry_scheduling(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            outcome = {
                "status": "RESEARCH_ERROR_PENDING",
                "error_type": "URLError",
                "error_at": "autonomous.py:1",
                "failure": {
                    "stage": "research_cycle",
                    "error_class": "transport",
                    "exception_type": "URLError",
                },
                "target_requests": 0,
            }
            result = self._run_hunt(memory, program, research_program=outcome)
            # Existing behavior unchanged: failed cycle, retry scheduled.
            self.assertEqual(result, 1)
            self.assertTrue(memory.program_retry_info("hcaptcha")["retry_pending"])
            events = self._events_since_cycle_start(state)
            kinds = [row["event"] for row in events]
            self.assertIn("retry_scheduled", kinds)
            self.assertIn("program_research_finished", kinds)
            self.assertLess(
                kinds.index("retry_scheduled"),
                kinds.index("program_research_finished"))
            retry_event = next(
                row for row in events if row["event"] == "retry_scheduled")
            self.assertEqual(retry_event["handle"], "hcaptcha")
            self.assertEqual(retry_event["failure_error_class"], "transport")
            finished = next(
                row for row in events if row["event"] == "program_research_finished")
            self.assertEqual(finished["status"], "RETRY_SCHEDULED")
            cycle_finished = next(
                row for row in reversed(events) if row["event"] == "cycle_finished")
            self.assertEqual(cycle_finished["outcome"], "FAILED")
            self.assertEqual(cycle_finished["exit_code"], 1)


if __name__ == "__main__":
    unittest.main()


class CycleTrailStdoutMirrorTests(unittest.TestCase):
    """PR #369 trail events mirrored to structured stdout logs, coexisting
    with PR #370's per-program retry diagnostics: stdout must retain the
    actual handle, cycle ID, decision/reason, retry deadline, and
    remaining seconds; mirror failures must never interrupt research."""

    def _run_hunt_capture(self, memory, program):
        from hunter350 import autonomous
        from hunter350.log_context import set_fields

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
                         return_value=[program]),
            patch.object(autonomous, "_research_eligible_programs",
                         return_value=[program]),
            patch.object(autonomous, "_filter_completed_programs",
                         return_value=([program], 0, 0)),
        ]
        for started in patches:
            started.start()
        output = StringIO()
        set_fields(cycle_id="boot-test:000007", program_handle="none")
        try:
            with redirect_stdout(output):
                result = autonomous.run_autonomous_hunt()
        finally:
            set_fields(cycle_id="", program_handle="none")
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

    def test_deferred_stdout_mirrors_and_370_diagnostics_coexist(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            retry = memory.record_failure(
                {"handle": "hcaptcha"}, "IncompleteResearchCycle",
                base_delay_minutes=15, max_delay_minutes=15,
                diagnostic={
                    "stage": "research_cycle",
                    "error_class": "incomplete_research",
                    "http_status": 404,
                })
            cycle_events_path(state).unlink(missing_ok=True)
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            result, stdout_events = self._run_hunt_capture(memory, program)
            self.assertEqual(result, 2)

            def only(name):
                rows = [e for e in stdout_events if e.get("event") == name]
                self.assertEqual(len(rows), 1, name)
                return rows[0]

            evaluated = only("program_selection_evaluated")
            self.assertEqual(evaluated["program_handle"], "hcaptcha")
            self.assertEqual(evaluated["cycle_id"], "boot-test:000007")
            self.assertEqual(evaluated["decision"], "RETRY_WAITING")
            self.assertEqual(evaluated["decision_reason"], "failure_retry_backoff")
            self.assertEqual(evaluated["retry_at"], retry["retry_at"])
            self.assertGreater(evaluated["retry_after_seconds"], 0)

            deferred = only("program_deferred")
            self.assertEqual(deferred["program_handle"], "hcaptcha")
            self.assertEqual(deferred["cycle_id"], "boot-test:000007")
            self.assertEqual(deferred["defer_reason"], "RETRY_WAITING")
            self.assertEqual(deferred["waiting_status"], "WAITING_FOR_RESEARCH_RETRY")
            self.assertEqual(deferred["retry_at"], retry["retry_at"])
            self.assertGreater(deferred["retry_after_seconds"], 0)

            # PR #370 diagnostics preserved alongside the mirrors.
            waiting = only("program_retry_waiting")
            self.assertEqual(waiting["program_handle"], "hcaptcha")
            self.assertEqual(waiting["retry_at"], retry["retry_at"])
            self.assertEqual(waiting["failure_http_status"], 404)
            aggregate = only("research_cycle_deferred")
            self.assertEqual(aggregate["retry_waiting_handles"], ["hcaptcha"])

            # Durable trail retains the same handle/deadline facts.
            trail = read_cycle_events(state)
            trail_evaluated = next(
                e for e in trail if e["event"] == "program_selection_evaluated")
            self.assertEqual(trail_evaluated["handle"], "hcaptcha")
            self.assertEqual(trail_evaluated["retry_at"], retry["retry_at"])
            trail_deferred = next(
                e for e in trail if e["event"] == "program_deferred")
            self.assertEqual(trail_deferred["handle"], "hcaptcha")
            self.assertEqual(trail_deferred["defer_reason"], "RETRY_WAITING")

    def test_retry_scheduled_mirrored_to_stdout_on_record_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            output = StringIO()
            with redirect_stdout(output):
                retry = memory.record_failure(
                    {"handle": "hcaptcha"}, "IncompleteResearchCycle",
                    base_delay_minutes=1, max_delay_minutes=15,
                    diagnostic={
                        "stage": "research_cycle",
                        "error_class": "incomplete_research",
                        "http_status": 404,
                    })
            mirrored = [
                __import__("json").loads(line)
                for line in output.getvalue().splitlines()
                if line.startswith("{")
            ]
            rows = [e for e in mirrored if e.get("event") == "retry_scheduled"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["program_handle"], "hcaptcha")
            self.assertEqual(rows[0]["retry_at"], retry["retry_at"])
            self.assertEqual(rows[0]["failure_attempts"], 1)
            self.assertEqual(rows[0]["failure_http_status"], 404)
            trail = read_cycle_events(state)
            self.assertEqual(trail[-1]["event"], "retry_scheduled")
            self.assertEqual(trail[-1]["handle"], "hcaptcha")

    def test_mirror_logging_failure_never_interrupts_research(self):
        from hunter350 import autonomous

        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            # record_failure mirror failure: retry + trail still succeed.
            with patch("hunter350.log_context.emit",
                       side_effect=RuntimeError("stdout broken")):
                retry = memory.record_failure(
                    {"handle": "hcaptcha"}, "IncompleteResearchCycle",
                    base_delay_minutes=1, max_delay_minutes=15)
            self.assertEqual(retry["failure_attempts"], 1)
            trail = read_cycle_events(state)
            self.assertEqual(trail[-1]["event"], "retry_scheduled")
            # Autonomous mirror helper swallows emit failures outright.
            with patch.object(autonomous, "emit_log",
                              side_effect=RuntimeError("stdout broken")):
                autonomous._mirror_cycle_event_to_stdout(
                    "program_deferred", program_handle="hcaptcha")

    def test_concurrent_appends_are_complete_and_readable(self):
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")

            def append_one(sequence):
                return append_cycle_event(
                    state, "program_selection_evaluated",
                    handle="hcaptcha", sequence_number=sequence)

            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(append_one, range(400)))
            self.assertTrue(all(results))
            events = read_cycle_events(state, limit=1000)
            seen = {row.get("sequence_number") for row in events}
            self.assertEqual(seen, set(range(400)))


class CycleTrailStdoutMirrorSanitizationTests(unittest.TestCase):
    """Every stdout mirror must pass the same sanitization as the durable
    trail: secret-shaped values injected through dynamic fields (handles,
    statuses, reasons, failure metadata) must leak into neither stdout
    nor the trail, while safe handles/deadlines are preserved."""

    SECRETS = ("abc123token", "xyzsecretvalue", "operator@example.com",
               "x.example/callback")

    def _assert_clean(self, text):
        for secret in self.SECRETS:
            self.assertNotIn(secret, text)

    def test_mirror_helper_sanitizes_dynamic_fields(self):
        from hunter350.autonomous import _mirror_cycle_event_to_stdout

        output = StringIO()
        with redirect_stdout(output):
            _mirror_cycle_event_to_stdout(
                "program_deferred", program_handle="hcaptcha",
                retry_at="https://x.example/callback?token=abc123token",
                note="Bearer xyzsecretvalue for operator@example.com\nINJECTED",
                oversized="A" * 5000,
                retry_after_seconds=240,
            )
        text = output.getvalue()
        self._assert_clean(text)
        self.assertNotIn("INJECTED\n", text)
        lines = [row for row in text.splitlines() if row.startswith("{")]
        self.assertEqual(len(lines), 1)
        event = __import__("json").loads(lines[0])
        self.assertEqual(event["program_handle"], "hcaptcha")
        self.assertEqual(event["retry_at"], "<url>")
        self.assertEqual(event["retry_after_seconds"], 240)
        self.assertLessEqual(len(event["oversized"]), 200)

    def test_retry_scheduled_mirror_and_trail_redact_injected_values(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            output = StringIO()
            with redirect_stdout(output):
                retry = memory.record_failure(
                    {"handle": "hcaptcha"},
                    "Evil https://x.example/callback?token=abc123token Bearer xyzsecretvalue",
                    base_delay_minutes=1, max_delay_minutes=15,
                    diagnostic={
                        "stage": "research_cycle",
                        "error_class": "incomplete_research",
                        "detail": "operator@example.com Bearer xyzsecretvalue",
                        "http_status": 404,
                    })
            stdout_text = output.getvalue()
            self._assert_clean(stdout_text)
            self._assert_clean(cycle_events_path(state).read_text())
            mirrored = [
                __import__("json").loads(line)
                for line in stdout_text.splitlines() if line.startswith("{")
            ]
            rows = [e for e in mirrored if e.get("event") == "retry_scheduled"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["program_handle"], "hcaptcha")
            self.assertEqual(rows[0]["retry_at"], retry["retry_at"])
            self.assertEqual(rows[0]["failure_http_status"], 404)

    def test_hunt_mirrors_redact_poisoned_persisted_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            state = str(Path(directory) / "research.json")
            memory = ResearchMemory(state)
            retry = memory.record_failure(
                {"handle": "hcaptcha"}, "URLError",
                base_delay_minutes=15, max_delay_minutes=15)
            # Poison persisted dynamic fields after the legitimate retry
            # was scheduled (status/reason strings are operator/runtime data).
            row = memory.state["programs"]["hcaptcha"]
            row["last_status"] = "https://x.example/callback?token=abc123token"
            row["rate_limit_reason"] = "Bearer xyzsecretvalue operator@example.com"
            cycle_events_path(state).unlink(missing_ok=True)

            from hunter350 import autonomous
            from hunter350.log_context import set_fields

            program = {"handle": "hcaptcha", "name": "hcaptcha"}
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
                             return_value=[program]),
                patch.object(autonomous, "_research_eligible_programs",
                             return_value=[program]),
                patch.object(autonomous, "_filter_completed_programs",
                             return_value=([program], 0, 0)),
            ]
            for started in patches:
                started.start()
            output = StringIO()
            set_fields(cycle_id="boot-test:000009", program_handle="none")
            try:
                with redirect_stdout(output):
                    result = autonomous.run_autonomous_hunt()
            finally:
                set_fields(cycle_id="", program_handle="none")
                for started in reversed(patches):
                    started.stop()
            self.assertEqual(result, 2)
            stdout_text = output.getvalue()
            trail_text = cycle_events_path(state).read_text()
            self.assertNotIn("abc123token", trail_text)
            self.assertNotIn("xyzsecretvalue", trail_text)
            # Mirrored events (selection/deferred/retry) are sanitized;
            # #370's own diagnostics remain present and intact.
            events = []
            for line in stdout_text.splitlines():
                if line.startswith("{"):
                    events.append(__import__("json").loads(line))
            for name in ("program_selection_evaluated", "program_deferred",
                         "program_retry_waiting", "research_cycle_deferred"):
                rows = [e for e in events if e.get("event") == name]
                self.assertEqual(len(rows), 1, name)
                self._assert_clean(__import__("json").dumps(rows[0]))
            self.assertEqual(
                next(e for e in events
                     if e["event"] == "program_deferred")["retry_at"],
                retry["retry_at"])
