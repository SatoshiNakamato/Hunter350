"""Cross-component test for discovery, durable browser progress, validation, and evidence gating.

All network boundaries are controlled; the test exercises the same production functions
used by the orchestrator, not reimplementations of their handoff formats.
"""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import autonomous, research_memory
from hunter350.autonomous_validation import run_autonomous_live_checks
from hunter350.evidence_pipeline import process_live_evidence_results
from hunter350.scope import ScopedAsset


class ProductionPipelineHandoffTests(unittest.TestCase):
    def test_discovered_inventory_survives_browser_page_then_reaches_live_validation_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = research_memory.ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "pipeline-demo", "policy": "authorized testing permitted",
                       "research_eligible": True}
            asset = ScopedAsset(
                identifier="api.example.test", asset_type="DOMAIN",
                eligible_for_submission=True, eligible_for_bounty=True,
                instruction="", max_severity="high", scope_reference="scope-demo",
                program_handle="pipeline-demo",
            )
            scan = {"observations": [{
                "url": "https://api.example.test/", "scope_reference": "scope-demo",
                "surface_manifest": {"inventory_truncated": False,
                    "pagination_complete": True, "cycle_complete": True,
                    "endpoints": [{"url": "http://api.example.test/v1/items?token=private",
                                   "declared_methods": ["GET"],
                                   "query_parameter_names": ["token"],
                                   "class_hints": ["api_exposure"]}]},
            }]}
            browser_page = {"status": "COMPLETED", "inventory_digest": "b" * 64,
                            "candidate_pages": 2, "next_offset": 1,
                            "coverage_complete": False, "pages": [{
                                "status": "RENDERED", "url": "https://api.example.test/",
                                "endpoints": ["https://api.example.test/v1/items"],
                            }]}
            with patch("hunter350.autonomous.run_browser_recon", return_value=browser_page) as browser:
                first = autonomous._run_resumable_browser_recon(
                    memory, program, scan, max_pages=1,
                )
            self.assertEqual(first["next_offset"], 1)
            recovered = research_memory.ResearchMemory(str(Path(directory) / "research.json"))
            self.assertEqual(recovered.work_cursor_for(
                "pipeline-demo", "browser_recon")["next_offset"], 1)
            with patch("hunter350.autonomous.run_browser_recon", return_value={
                **browser_page, "next_offset": 2, "coverage_complete": True,
            }) as resumed_browser:
                autonomous._run_resumable_browser_recon(
                    recovered, program, scan, max_pages=1,
                )
            self.assertEqual(resumed_browser.call_args.kwargs["start_offset"], 1)

            with patch("hunter350.autonomous_validation._current_assets", return_value=[asset]), \
                 patch("hunter350.autonomous_validation._request", return_value={
                     "status": 200, "headers": {}, "body": "synthetic marker",
                     "has_set_cookie": False,
                 }) as request, \
                 patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                       side_effect=lambda *args, **kwargs: (lambda **inner: True)), \
                 patch("hunter350.autonomous_validation.time.sleep"):
                validated = run_autonomous_live_checks(program, scan, max_checks=1, delay=0)
            self.assertGreater(validated["checks_run"], 0)
            self.assertTrue(request.call_args.args[0].startswith("https://api.example.test/"))
            self.assertNotIn("private", request.call_args.args[0])
            self.assertEqual(validated["results"][0]["scope_reference"], "scope-demo")

            # Ordinary live-check output is not itself report proof. The actual
            # evidence gate must leave it pending/ignored absent a registered adapter package.
            with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=recovered), \
                 patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                     **program, "research_eligible": True,
                 }), \
                 patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[]):
                report = process_live_evidence_results(validated["results"],
                                                       "pipeline-demo", program=program)
            self.assertEqual(report["validated"], 0)
            self.assertEqual(report["external_submissions"], 0)
            browser.assert_called_once()


if __name__ == "__main__":
    unittest.main()
