"""Tests that the two AI providers run independently with separate cursors."""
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


class IndependentAIResearchTests(unittest.TestCase):
    def test_freeai_is_paused_by_default_even_when_key_is_present(self):
        memory = FakeMemory()
        calls = []
        with (
            patch.dict(os.environ, {"FREEPI_API_KEY": "primary", "FREEAI_API_KEY": "secondary"}, clear=True),
            patch("hunter350.autonomous._knowledge_feedback", return_value=[]),
            patch("hunter350.autonomous.analyze_surface", side_effect=lambda _inventory, **kw: (
                calls.append(kw["provider"]) or {
                    "status": "ANALYZED", "provider": kw["provider"], "recommendations": [],
                    "candidate_endpoints": 0, "endpoint_count": 0,
                    "inventory_digest": "digest", "next_offset": 0,
                    "cycle_complete": True, "coverage_complete": True,
                }
            )),
        ):
            _run_resumable_ai_analysis(
                memory, {"handle": "sample"}, {"observations": []}, phase="ai_triage_test",
            )
        self.assertEqual(calls, ["freepi"])

    def test_both_providers_run_and_keep_separate_cursors(self):
        memory = FakeMemory()
        calls = []

        def analyze(_inventory, *, provider, start_offset=0, cursor_digest=""):
            calls.append(provider)
            return {
                "status": "ANALYZED",
                "provider": provider,
                "recommendations": [{
                    "endpoint": "https://example.test/api",
                    "scope_reference": "scope-a",
                    "class": "business_logic" if provider == "freeai" else "idor",
                    "root_cause_hypothesis": provider + " distinct cause",
                    "rationale": provider + " independent rationale",
                }],
                "providers_attempted": [provider],
                "provider_attempts": {provider: 1},
                "candidate_endpoints": 1,
                "endpoint_count": 1,
                "inventory_digest": "digest-" + provider,
                "next_offset": 0,
                "cycle_complete": True,
                "coverage_complete": True,
            }

        with (
            patch.dict(os.environ, {"FREEPI_API_KEY": "primary", "FREEAI_API_KEY": "secondary", "HUNTER350_FREEAI_ENABLED": "true"}, clear=True),
            patch("hunter350.autonomous._knowledge_feedback", return_value=[]),
            patch("hunter350.autonomous.analyze_surface", side_effect=analyze),
        ):
            result = _run_resumable_ai_analysis(
                memory, {"handle": "sample"}, {"observations": []}, phase="ai_triage_test",
            )

        self.assertEqual(calls, ["freepi", "freeai"])
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(
            {row["research_provider"] for row in result["recommendations"]},
            {"freepi", "freeai"},
        )
        self.assertIn(("sample", "ai_triage_test_freepi"), memory.cursors)
        self.assertIn(("sample", "ai_triage_test_freeai"), memory.cursors)

    def test_freeai_receives_freepi_hypotheses_only_as_unproven_context(self):
        memory = FakeMemory()
        freeai_inventory = {}

        def analyze(inventory, *, provider, start_offset=0, cursor_digest=""):
            if provider == "freeai":
                freeai_inventory.update(inventory)
            return {
                "status": "ANALYZED",
                "provider": provider,
                "recommendations": ([{
                    "endpoint": "https://example.test/api",
                    "scope_reference": "scope-a",
                    "class": "idor",
                    "root_cause_hypothesis": "possible cross-account object access",
                    "rationale": "identifier may be insufficiently bound",
                }] if provider == "freepi" else []),
                "providers_attempted": [provider],
                "provider_attempts": {provider: 1},
                "candidate_endpoints": 1,
                "endpoint_count": 1,
                "inventory_digest": "digest-" + provider,
                "next_offset": 0,
                "cycle_complete": True,
                "coverage_complete": True,
            }

        with (
            patch.dict(os.environ, {"FREEPI_API_KEY": "primary", "FREEAI_API_KEY": "secondary"}, clear=True),
            patch("hunter350.autonomous._knowledge_feedback", return_value=[]),
            patch("hunter350.autonomous.analyze_surface", side_effect=analyze),
        ):
            _run_resumable_ai_analysis(
                memory, {"handle": "sample"}, {"observations": []}, phase="ai_triage_test",
            )

        feedback = freeai_inventory["validation_feedback"]
        prior = next(row for row in feedback if row.get("research_provider") == "freepi")
        self.assertEqual(prior["proof_status"], "NOT_PROVEN")
        self.assertEqual(prior["status"], "OTHER_PROVIDER_HYPOTHESIS")
        self.assertIn("cross-account", prior["root_cause_hypothesis"])


if __name__ == "__main__":
    unittest.main()
