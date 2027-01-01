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


class BrowserMemoryAbortDeferralTests(unittest.TestCase):
    """Zero-page browser memory aborts must defer instead of relaunching."""

    HANDLE = "pipeline-demo"
    DIGEST = "b" * 64

    def _memory(self, directory):
        return research_memory.ResearchMemory(str(Path(directory) / "research.json"))

    def _abort_outcome(self, **overrides):
        outcome = {
            "status": "BROWSER_MEMORY_PRESSURE_ABORTED",
            "abort_reason": "CGROUP_MEMORY_PRESSURE",
            "pages_rendered": 0, "endpoints_discovered": 0,
            "blocked_requests": 0, "allowed_requests": 0, "pages": [],
            "coverage_complete": False,
            "inventory_digest": self.DIGEST, "next_offset": 1,
            "candidate_pages": 5, "processed_pages": 0,
        }
        outcome.update(overrides)
        return outcome

    def test_zero_page_memory_abort_defers_and_preserves_cursor(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = self._memory(directory)
            program = {"handle": self.HANDLE}
            memory.set_work_cursor(self.HANDLE, "browser_recon", self.DIGEST, 1, 5)
            with patch("hunter350.autonomous.run_browser_recon",
                       return_value=self._abort_outcome()):
                outcome = autonomous._run_resumable_browser_recon(
                    memory, program, {}, max_pages=2,
                )
            self.assertEqual(outcome["status"], "BROWSER_MEMORY_PRESSURE_ABORTED")
            self.assertEqual(outcome["memory_abort_attempts"], 1)
            self.assertEqual(outcome["memory_abort_deferral_seconds"], 300)
            # Existing work rate-limit mechanism now gates the next cycle.
            self.assertTrue(memory.work_rate_limited(self.HANDLE, "browser_recon"))
            info = memory.work_rate_limit_info(self.HANDLE, "browser_recon")
            self.assertEqual(info["reason"], "BROWSER_MEMORY_PRESSURE")
            self.assertGreater(info["retry_after_seconds"], 0)
            self.assertLessEqual(info["retry_after_seconds"], 300)
            # Cursor preserved at the unprocessed seed and persisted, so a
            # worker restart resumes rather than skipping or relaunching hot.
            cursor = memory.work_cursor_for(self.HANDLE, "browser_recon")
            self.assertEqual(cursor["next_offset"], 1)
            self.assertEqual(cursor["cursor_state"]["memory_abort_attempts"], 1)
            recovered = research_memory.ResearchMemory(
                str(Path(directory) / "research.json"))
            self.assertTrue(recovered.work_rate_limited(self.HANDLE, "browser_recon"))
            self.assertEqual(recovered.work_cursor_for(
                self.HANDLE, "browser_recon")["next_offset"], 1)

    def test_repeated_zero_page_memory_aborts_escalate_within_cap(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = self._memory(directory)
            program = {"handle": self.HANDLE}
            memory.set_work_cursor(self.HANDLE, "browser_recon", self.DIGEST, 1, 5)
            deferrals = []
            for expected_attempts in (1, 2, 3):
                with patch("hunter350.autonomous.run_browser_recon",
                           return_value=self._abort_outcome()):
                    outcome = autonomous._run_resumable_browser_recon(
                        memory, program, {}, max_pages=2,
                    )
                self.assertEqual(outcome["memory_abort_attempts"], expected_attempts)
                deferrals.append(outcome["memory_abort_deferral_seconds"])
            self.assertEqual(deferrals, [300, 600, 1200])
            # The bound holds regardless of attempt count.
            bounded = autonomous._browser_memory_abort_deferral_seconds
            self.assertEqual(
                [bounded(a) for a in (1, 2, 3, 4, 5, 6, 50)],
                [300, 600, 1200, 2400, 3600, 3600, 3600],
            )

    def test_memory_abort_with_progress_records_no_deferral(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = self._memory(directory)
            program = {"handle": self.HANDLE}
            memory.set_work_cursor(self.HANDLE, "browser_recon", self.DIGEST, 1, 5)
            with patch("hunter350.autonomous.run_browser_recon", return_value={
                **self._abort_outcome(), "processed_pages": 2, "next_offset": 3,
            }):
                outcome = autonomous._run_resumable_browser_recon(
                    memory, program, {}, max_pages=2,
                )
            self.assertNotIn("memory_abort_deferral_seconds", outcome)
            self.assertFalse(memory.work_rate_limited(self.HANDLE, "browser_recon"))
            self.assertEqual(memory.work_cursor_for(
                self.HANDLE, "browser_recon")["next_offset"], 3)

    def test_deferral_prevents_immediate_relaunch_next_cycle(self):
        # Drive the REAL _research_program: with a browser_recon work rate
        # limit active, the cycle must defer before Chromium launch.
        from contextlib import redirect_stdout
        from io import StringIO

        with tempfile.TemporaryDirectory() as directory:
            memory = self._memory(directory)
            program = {"handle": "hcaptcha", "name": "hcaptcha"}
            memory.record_failure(
                dict(program), "URLError", base_delay_minutes=60,
                max_delay_minutes=60,
                diagnostic={"stage": "research_cycle", "error_class": "transport",
                            "exception_type": "URLError",
                            "error_at": "autonomous.py:123"},
            )
            memory.set_work_rate_limit(
                "hcaptcha", "browser_recon", 300, "BROWSER_MEMORY_PRESSURE")
            coverage = {
                "coverage_complete": True, "cycle_complete": True,
                "page_complete": True, "scope_digest": "scope-digest-1",
                "next_offset": 1, "page_start": 0, "page_end_exclusive": 1,
                "total_eligible_targets": 1, "wildcard_discovery_complete": True,
                "wildcard_coverage_status": "COMPLETE",
            }
            scan_result = {"status": "SCAN_COMPLETED", "scanned": [],
                           "observations": [], "scope_coverage": coverage}
            benign = {"status": "CHECKS_COMPLETED", "checks_run": 0, "results": [],
                      "coverage_complete": True, "cycle_complete": True}
            browser_patch = patch.object(autonomous, "_run_resumable_browser_recon",
                                         return_value={"status": "COMPLETED"})
            browser = browser_patch.start()
            self.addCleanup(browser_patch.stop)
            patches = [
                patch.object(autonomous, "scan_program", return_value=scan_result),
                patch.object(autonomous, "_run_resumable_ai_analysis", return_value={
                    "status": "ANALYZED", "provider": "stub", "recommendations": [],
                    "provider_attempts": {}, "provider_errors": {}, "errors": [],
                    "coverage_complete": True, "endpoint_count": 0,
                    "next_offset": 0, "candidate_endpoints": 0,
                }),
                patch.object(autonomous, "_run_resumable_live_checks",
                             return_value=dict(benign)),
                patch.object(autonomous, "_run_resumable_ssrf_checks",
                             return_value=dict(benign)),
                patch.object(autonomous, "_run_resumable_fixture_validators",
                             return_value={
                                 "status": "FIXTURE_NOT_CONFIGURED", "checks_run": 0,
                                 "results": [], "readiness": {},
                                 "classes_attempted": [], "fixture_requests": 0,
                             }),
                patch.object(autonomous, "run_approved_chain_edge_fixtures",
                             return_value={
                                 "status": "NO_PROVEN_EDGES", "checks_run": 0,
                                 "results": [], "coverage_complete": True,
                                 "cycle_complete": True, "inventory_digest": "",
                                 "candidate_edges": 0,
                             }),
                patch.object(autonomous, "heavy_stage_deferred",
                             return_value=(False, "")),
                patch.object(autonomous, "_nuclei_stage_enabled", return_value=False),
                patch.object(autonomous, "public_poc_patterns", return_value=[]),
            ]
            for started in patches:
                started.start()
            try:
                with redirect_stdout(StringIO()):
                    outcome = autonomous._research_program(memory, dict(program), 1, 1, 1)
            finally:
                for started in reversed(patches):
                    started.stop()
            browser.assert_not_called()
            self.assertEqual(outcome["status"], "PROCESSED")
            # The recorded run history shows the cycle deferred at the
            # existing rate-limit gate instead of launching Chromium.
            runs = memory.state.get("runs") or []
            self.assertTrue(runs)
            self.assertEqual(
                runs[-1]["details"]["browser_status"], "DEFERRED_SERVER_RATE_LIMIT")


if __name__ == "__main__":
    unittest.main()
