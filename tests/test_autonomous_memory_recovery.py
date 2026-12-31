"""Memory-pressure recovery must not recursively serialize the full state."""
import builtins
import gc
import unittest
import weakref
from unittest.mock import patch

from hunter350 import autonomous


class _MemoryStub:
    def __init__(self, error):
        self.error = error
        self.retry_calls = 0
        self.save_calls = 0

    def record_failure(self, selected, error_type, *, base_delay_minutes=15, max_delay_minutes=360,
                       diagnostic=None):
        self.retry_calls += 1
        assert self.error.__traceback__ is None
        assert self.collect.called
        return {
            "failure_attempts": 2,
            "retry_after_minutes": base_delay_minutes,
            "retry_at": "test-only",
        }

    def save(self):
        self.save_calls += 1
        assert self.error.__traceback__ is None
        assert self.collect.called


class AutonomousMemoryRecoveryTests(unittest.TestCase):
    def test_memory_error_traceback_frames_are_released_before_retry_state_write(self):
        class Payload:
            pass

        references = []

        def fail_with_large_local():
            payload = Payload()
            references.append(weakref.ref(payload))
            raise builtins.MemoryError("simulated research allocation failure")

        real_collect = gc.collect
        try:
            fail_with_large_local()
        except builtins.MemoryError as error:
            error_ref = error
            memory = _MemoryStub(error)
            with (
                patch.object(autonomous.gc, "collect", side_effect=real_collect) as collect,
                patch.object(autonomous, "memory_snapshot", return_value={"available_mb": 300}),
                patch.object(autonomous, "memory_floor_mb", return_value=256),
            ):
                memory.collect = collect
                error_type, error_at = autonomous._release_exception_frames(error)
                result = autonomous._schedule_memory_pressure_retry(
                    memory, {"handle": "wickr"}, error_type, error_at
                )

        self.assertIsNone(error_ref.__traceback__)
        self.assertIsNone(references[0](), "failed-stage frame locals must be collectable")
        self.assertEqual(memory.retry_calls, 1)
        self.assertEqual(memory.save_calls, 1)
        self.assertEqual(result["retry_after_minutes"], 60)
        self.assertIn("test_autonomous_memory_recovery.py:", result["error_at"])

    def test_failed_snapshot_save_does_not_mask_memory_pressure_retry(self):
        try:
            raise builtins.MemoryError("simulated allocation failure")
        except builtins.MemoryError as error:
            class SaveFails(_MemoryStub):
                def save(self):
                    raise builtins.MemoryError("still low on memory")

            memory = SaveFails(error)
            with (
                patch.object(autonomous.gc, "collect") as collect,
                patch.object(autonomous, "memory_snapshot", return_value={"available_mb": 300}),
                patch.object(autonomous, "memory_floor_mb", return_value=256),
                self.assertLogs(autonomous._LOG, level="WARNING") as captured,
            ):
                memory.collect = collect
                error_type, error_at = autonomous._release_exception_frames(error)
                result = autonomous._schedule_memory_pressure_retry(
                    memory, {"handle": "wickr"}, error_type, error_at
                )

        self.assertEqual(memory.retry_calls, 1)
        self.assertTrue(any("state save deferred" in message for message in captured.output))
        self.assertEqual(result["retry_after_minutes"], 60)

    def test_unknown_headroom_skips_full_snapshot_rewrite(self):
        try:
            raise builtins.MemoryError("simulated allocation failure")
        except builtins.MemoryError as error:
            memory = _MemoryStub(error)
            with (
                patch.object(autonomous.gc, "collect") as collect,
                patch.object(autonomous, "memory_snapshot", return_value={"available_mb": None}),
                patch.object(autonomous, "memory_floor_mb", return_value=256),
            ):
                memory.collect = collect
                error_type, error_at = autonomous._release_exception_frames(error)
                result = autonomous._schedule_memory_pressure_retry(
                    memory, {"handle": "wickr"}, error_type, error_at
                )

        self.assertEqual(memory.retry_calls, 1)
        self.assertEqual(memory.save_calls, 0)
        self.assertEqual(result["retry_after_minutes"], 60)

    def test_non_memory_exception_frames_are_released_too(self):
        class Payload:
            pass

        references = []

        def fail_with_large_local():
            payload = Payload()
            references.append(weakref.ref(payload))
            raise ValueError("ordinary research-stage failure")

        real_collect = gc.collect
        try:
            fail_with_large_local()
        except ValueError as error:
            error_ref = error
            with patch.object(autonomous.gc, "collect", side_effect=real_collect):
                error_type, error_at = autonomous._release_exception_frames(error)

        self.assertEqual(error_type, "ValueError")
        self.assertIn("test_autonomous_memory_recovery.py:", error_at)
        self.assertIsNone(error_ref.__traceback__)
        self.assertIsNone(references[0](), "ordinary failure frames must not pin large locals")

    def test_failure_persistence_runs_only_after_research_frame_unwinds(self):
        class Payload:
            pass

        references = []
        captured_errors = []

        def research_frame():
            payload = Payload()
            references.append(weakref.ref(payload))
            try:
                raise ValueError("ordinary research failure")
            except ValueError as error:
                captured_errors.append(error)
                error_type, error_at = autonomous._release_exception_frames(error)
                return {
                    "status": "RESEARCH_ERROR_PENDING",
                    "error_type": error_type,
                    "error_at": error_at,
                    "target_requests": 0,
                }

        outcome = research_frame()
        self.assertIsNone(references[0](), "research locals must be released before persistence")
        memory = _MemoryStub(captured_errors[0])
        real_collect = gc.collect
        with patch.object(autonomous.gc, "collect", side_effect=real_collect) as collect:
            memory.collect = collect
            result = autonomous._persist_research_failure_after_unwind(
                memory, {"handle": "wickr"}, outcome, 1
            )

        self.assertEqual(memory.retry_calls, 1)
        self.assertEqual(memory.save_calls, 1)
        self.assertEqual(result["status"], "RETRY_SCHEDULED")

    def test_memory_failure_uses_extended_retry_after_research_frame_unwinds(self):
        class Payload:
            pass

        references = []
        captured_errors = []

        def research_frame():
            payload = Payload()
            references.append(weakref.ref(payload))
            try:
                raise builtins.MemoryError("research allocation pressure")
            except builtins.MemoryError as error:
                captured_errors.append(error)
                error_type, error_at = autonomous._release_exception_frames(error)
                return {
                    "status": "MEMORY_PRESSURE_PENDING",
                    "error_type": error_type,
                    "error_at": error_at,
                    "target_requests": 0,
                }

        outcome = research_frame()
        self.assertIsNone(references[0]())
        memory = _MemoryStub(captured_errors[0])
        real_collect = gc.collect
        with (
            patch.object(autonomous.gc, "collect", side_effect=real_collect) as collect,
            patch.object(autonomous, "memory_snapshot", return_value={"available_mb": 300}),
            patch.object(autonomous, "memory_floor_mb", return_value=256),
        ):
            memory.collect = collect
            result = autonomous._persist_research_failure_after_unwind(
                memory, {"handle": "wickr"}, outcome, 1
            )

        self.assertEqual(memory.retry_calls, 1)
        self.assertEqual(memory.save_calls, 1)
        self.assertEqual(result["status"], "MEMORY_PRESSURE_RETRY")

    def test_retry_marker_failure_falls_back_without_raising(self):
        try:
            raise builtins.MemoryError("simulated allocation failure")
        except builtins.MemoryError as error:
            class RetryFails:
                def record_failure(self, *args, **kwargs):
                    raise builtins.MemoryError("still low on memory")

            with patch.object(autonomous.gc, "collect"):
                error_type, error_at = autonomous._release_exception_frames(error)
                result = autonomous._schedule_memory_pressure_retry(
                    RetryFails(), {"handle": "wickr"}, error_type, error_at
                )

        self.assertEqual(result["retry_after_minutes"], 60)
        self.assertEqual(result["failure_attempts"], 0)
        self.assertIn("test_autonomous_memory_recovery.py:", result["error_at"])


if __name__ == "__main__":
    unittest.main()
