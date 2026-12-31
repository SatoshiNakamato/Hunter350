"""AI hypothesis selection flows into the production queue and recorded validation."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.autonomous import _run_resumable_ai_analysis
from hunter350.autonomous_validation import run_autonomous_live_checks
from hunter350.research_memory import ResearchMemory
from hunter350.scope import ScopedAsset
from hunter350.validation_engine import build_validation_queue


class AiToValidationRuntimeTests(unittest.TestCase):
    def test_provider_result_is_bound_to_discovered_route_executed_and_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            handle = "ai-pipeline"
            endpoint = "https://api.example.test/account"
            asset = ScopedAsset("api.example.test", "DOMAIN", True, True, "", "high",
                                "scope-ai", handle)
            program = {"handle": handle, "url": "https://program.example/policy",
                       "policy": "Automated security testing is permitted.",
                       "research_eligible": True}
            scan = {"observations": [{"url": "https://api.example.test/",
                "scope_reference": "scope-ai", "surface_manifest": {
                    "inventory_truncated": False, "pagination_complete": True,
                    "cycle_complete": True, "endpoints": [{"url": endpoint,
                        "declared_methods": ["GET"], "class_hints": [],
                        "query_parameter_names": ["id"]}]}}]}
            recommendation = {"endpoint": endpoint, "scope_reference": "scope-ai",
                              "class": "cors", "severity": "low",
                              "root_cause_hypothesis": "Check controlled cross-origin boundary."}
            with patch.dict(os.environ, {"FREEPI_API_KEY": "test-provider-key"}, clear=True), \
                 patch("hunter350.autonomous._knowledge_feedback", return_value=[]), \
                 patch("hunter350.autonomous.analyze_surface", return_value={
                     "status": "ANALYZED", "provider": "freepi",
                     "recommendations": [recommendation], "candidate_endpoints": 1,
                     "endpoint_count": 1, "inventory_digest": "a" * 64,
                     "next_offset": 1, "cycle_complete": True,
                     "coverage_complete": True,
                 }) as provider:
                ai = _run_resumable_ai_analysis(memory, program, scan, phase="ai_triage_e2e")
            self.assertEqual(provider.call_args.kwargs["provider"], "freepi")
            self.assertEqual(ai["recommendations"][0]["endpoint"], endpoint)
            memory.record_ai_hypotheses(handle, ai["recommendations"])
            queue = build_validation_queue(program, scan, ai)
            self.assertEqual(queue["task_count"], 1)
            self.assertEqual(queue["tasks"][0]["class"], "cors")
            self.assertEqual(queue["tasks"][0]["endpoint"], endpoint)
            self.assertEqual(queue["tasks"][0]["status"], "QUEUED_NOT_EXECUTED")
            self.assertEqual(queue["tasks"][0]["proof_status"], "NOT_PROVEN")

            with patch("hunter350.autonomous_validation._current_assets", return_value=[asset]), \
                 patch("hunter350.autonomous_validation._request", return_value={
                     "status": 200, "headers": {}, "body": "", "has_set_cookie": False,
                 }) as request, \
                 patch("hunter350.autonomous_validation.probe_cors",
                       return_value={"status": 204, "allow_origin": "https://attacker.invalid"}), \
                 patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                       side_effect=lambda *args, **kwargs: (lambda **inner: True)), \
                 patch("hunter350.autonomous_validation.time.sleep"):
                outcome = run_autonomous_live_checks(program, scan, max_checks=2, delay=0)
            self.assertGreater(outcome["checks_run"], 0)
            self.assertTrue(all(row.get("scope_reference") == "scope-ai"
                                for row in outcome["results"] if row.get("scope_reference")))
            request.assert_called()
            memory.record_validation_outcomes(handle, outcome["results"])
            reloaded = ResearchMemory(str(Path(directory) / "research.json"))
            self.assertTrue(reloaded.ai_hypothesis_tasks(handle))
            self.assertTrue(reloaded.class_research_stats(handle))


if __name__ == "__main__":
    unittest.main()
