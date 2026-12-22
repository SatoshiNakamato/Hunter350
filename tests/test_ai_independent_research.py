"""Tests that every autonomous AI task is assigned to FreePI only."""
import os
import unittest
from unittest.mock import patch

from hunter350.autonomous import _run_resumable_ai_analysis


class FakeMemory:
    def __init__(self):
        self.cursors = {}

    def work_cursor_for(self, handle, phase):
        return self.cursors.get((handle, phase), {})

    def pending_ai_tasks(self):
        return []

    def set_work_cursor(self, handle, phase, digest, next_offset, count, *, cycle_complete):
        self.cursors[(handle, phase)] = {
            "inventory_digest": digest,
            "next_offset": next_offset,
            "candidate_count": count,
            "cycle_complete": cycle_complete,
        }


class FreePIOnlyResearchTests(unittest.TestCase):
    def test_all_autonomous_tasks_use_freepi_even_if_freeai_is_configured(self):
        memory = FakeMemory()
        calls = []

        def analyze(_inventory, *, provider, start_offset=0, cursor_digest=""):
            calls.append(provider)
            return {
                "status": "ANALYZED", "provider": provider, "recommendations": [],
                "candidate_endpoints": 0, "endpoint_count": 0,
                "inventory_digest": "digest", "next_offset": 0,
                "cycle_complete": True, "coverage_complete": True,
            }

        with (
            patch.dict(os.environ, {
                "FREEPI_API_KEY": "primary",
                "FREEAI_API_KEY": "secondary",
                "HUNTER350_FREEAI_ENABLED": "true",
            }, clear=True),
            patch("hunter350.autonomous._knowledge_feedback", return_value=[]),
            patch("hunter350.autonomous.analyze_surface", side_effect=analyze),
        ):
            result = _run_resumable_ai_analysis(
                memory, {"handle": "sample"}, {"observations": []}, phase="ai_triage_test",
            )

        self.assertEqual(calls, ["freepi"])
        self.assertEqual(result["provider"], "freepi")
        self.assertEqual(result["status"], "ANALYZED")
        self.assertTrue(result["coverage_complete"])
        self.assertIn(("sample", "ai_triage_test_freepi"), memory.cursors)
        self.assertNotIn(("sample", "ai_triage_test_freeai"), memory.cursors)

    def test_freepi_missing_does_not_fall_back_to_freeai(self):
        memory = FakeMemory()
        with (
            patch.dict(os.environ, {"FREEAI_API_KEY": "secondary"}, clear=True),
            patch("hunter350.autonomous._knowledge_feedback", return_value=[]),
        ):
            result = _run_resumable_ai_analysis(
                memory, {"handle": "sample"}, {"observations": []}, phase="ai_triage_test",
            )
        self.assertEqual(result["status"], "SKIPPED_NO_API_KEY")
        self.assertEqual(result["provider"], "none")


if __name__ == "__main__":
    unittest.main()
