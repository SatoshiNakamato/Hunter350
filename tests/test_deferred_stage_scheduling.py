"""Regression tests for fair, persistent scheduling of deferred heavy stages.

Production defect: browser reconnaissance and chain-component revalidation
were measured only at fixed, memory-polluted points of the research cycle
(browser admission *after* surface discovery, chain revalidation at cycle
end). A resource-guard deferral left no durable record, so the next cycle
re-decided identically and the stage could starve indefinitely while other
work proceeded.

The fix persists consecutive deferrals per stage (count + last reason) and,
once a stage is starved, grants it an early cycle-start attempt -- before
surface discovery inflates the working set -- from persisted inputs only
(browser seeds / chain candidates). Guard thresholds are unchanged, server
rate limits never count as resource deferrals, deferred cursors never
advance, and unrelated deterministic work always continues.
"""
from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

from hunter350 import autonomous
from hunter350.research_memory import MemoryError, ResearchMemory

HANDLE = "hcaptcha"
PROGRAM = {"handle": HANDLE, "name": HANDLE}
CHAIN_TASK = {
    "class": "ssrf", "program": HANDLE, "scope_reference": "scope-1",
    "endpoint": "https://example.com/fetch", "severity": "high",
}
SEED_OBSERVATIONS = [
    {"url": "https://example.com/a", "scope_reference": "scope-1",
     "surface_manifest": {"endpoints": []}},
    {"url": "https://example.com/b", "scope_reference": "scope-1",
     "surface_manifest": {"endpoints": []}},
]
EXPECTED_SEEDS = [
    {"url": "https://example.com/a", "scope_reference": "scope-1"},
    {"url": "https://example.com/b", "scope_reference": "scope-1"},
]


class StageDeferralMemoryTests(unittest.TestCase):
    """Durable deferral accounting and browser-seed persistence."""

    def test_deferrals_count_consecutively_and_persist_reason(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            first = memory.record_stage_deferral(HANDLE, "browser_recon", "memory=500MB>=ceiling=488MB")
            self.assertEqual(first["count"], 1)
            second = memory.record_stage_deferral(HANDLE, "browser_recon", "cpu=0.99>=ceiling=0.9")
            self.assertEqual(second["count"], 2)
            self.assertEqual(second["total_count"], 2)
            self.assertEqual(second["reason"], "cpu=0.99>=ceiling=0.9")
            self.assertTrue(second["updated_at"])

            reloaded = ResearchMemory(path)
            row = reloaded.stage_deferral(HANDLE, "browser_recon")
            self.assertEqual(row["count"], 2)
            self.assertEqual(row["reason"], "cpu=0.99>=ceiling=0.9")

    def test_clear_resets_consecutive_count_but_preserves_total(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_stage_deferral(HANDLE, "chain_component_revalidation", "memory low")
            memory.record_stage_deferral(HANDLE, "chain_component_revalidation", "memory low")
            memory.clear_stage_deferral(HANDLE, "chain_component_revalidation")
            cleared = memory.stage_deferral(HANDLE, "chain_component_revalidation")
            self.assertEqual(cleared.get("count", 0), 0)
            self.assertEqual(cleared.get("total_count"), 2)
            again = memory.record_stage_deferral(
                HANDLE, "chain_component_revalidation", "memory low")
            self.assertEqual(again["count"], 1)
            self.assertEqual(again["total_count"], 3)

    def test_deferral_requires_handle_and_phase_clear_is_safe_noop(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            with self.assertRaises(MemoryError):
                memory.record_stage_deferral("", "browser_recon")
            with self.assertRaises(MemoryError):
                memory.record_stage_deferral(HANDLE, "")
            memory.clear_stage_deferral("", "")  # must not raise
            memory.clear_stage_deferral(HANDLE, "never_recorded")  # must not raise

    def test_browser_seeds_are_bounded_deduped_and_sanitized(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            rows = [
                {"url": "https://example.com/a", "scope_reference": "scope-1"},
                {"url": "https://example.com/a", "scope_reference": "scope-1"},  # dupe
                {"url": "https://example.com/b"},  # missing scope reference
                {"url": "", "scope_reference": "scope-1"},  # empty url
                {"url": "https://example.com/c d", "scope_reference": "scope-1"},  # space
                {"url": "https://example.com/e\x01", "scope_reference": "scope-1"},  # control
                "not-a-dict",
                {"url": "https://example.com/f", "scope_reference": "scope-1",
                 "secret": "must-not-be-retained"},
            ]
            rows += [
                {"url": f"https://example.com/{i}", "scope_reference": "scope-1"}
                for i in range(300)
            ]
            stored = memory.record_browser_seeds(HANDLE, rows)
            self.assertEqual(stored, 200)  # hard cap
            seeds = memory.browser_seeds(HANDLE)
            self.assertEqual(len(seeds), 200)
            self.assertEqual(seeds[0], EXPECTED_SEEDS[0] | {"url": "https://example.com/a"})
            self.assertNotIn("secret", seeds[1])
            self.assertTrue(all(set(seed) == {"url", "scope_reference"} for seed in seeds))

            # Returned rows are copies; mutating them cannot corrupt state.
            seeds[0]["url"] = "https://evil.example/"
            self.assertNotEqual(
                memory.browser_seeds(HANDLE)[0]["url"], "https://evil.example/")

            reloaded = ResearchMemory(path)
            self.assertEqual(len(reloaded.browser_seeds(HANDLE)), 200)


class DeferredStageSchedulingCycleTests(unittest.TestCase):
    """Drive the real _research_program with only heavy-stage wrappers stubbed."""

    def _scan_result(self, observations):
        return {
            "status": "SCAN_COMPLETED", "scanned": [], "observations": observations,
            "scope_coverage": {
                "coverage_complete": False, "cycle_complete": False,
                "page_complete": False, "scope_digest": "scope-digest-1",
                "next_offset": 0, "page_start": 0, "page_end_exclusive": 0,
                "total_eligible_targets": 1, "wildcard_discovery_complete": True,
                "wildcard_coverage_status": "COMPLETE",
            },
        }

    def _run_cycle(self, memory, mocks, *, deferred, observations=(), ai_status="ANALYZED"):
        scan_mock, _browser_mock, _executor_mock, ai_mock = mocks
        scan_mock.return_value = self._scan_result(list(observations))
        ai_mock.return_value = {
            "status": ai_status, "provider": "stub", "recommendations": [],
            "provider_attempts": {}, "provider_errors": {}, "errors": [],
            "coverage_complete": ai_status == "ANALYZED",
            "endpoint_count": 0, "next_offset": 0, "candidate_endpoints": 0,
        }
        deferred_now = set(deferred)

        def guard(stage, sample=True, raw_floor_mb=None):
            if stage in deferred_now:
                return True, f"memory=999MB>=ceiling=488MB(stage={stage})"
            return False, ""

        with (
            patch.object(autonomous, "heavy_stage_deferred", side_effect=guard),
            patch.dict(os.environ, {"HUNTER350_BROWSER_ENABLED": "true"}),
            redirect_stdout(StringIO()),
        ):
            return autonomous._research_program(memory, dict(PROGRAM), 1, 1, 1)

    def _harness(self):
        benign_checks = {
            "status": "CHECKS_COMPLETED", "checks_run": 0, "results": [],
            "coverage_complete": True, "cycle_complete": True,
        }
        patches = [
            patch.object(autonomous, "scan_program"),
            patch.object(autonomous, "_run_resumable_ai_analysis"),
            patch.object(autonomous, "_run_resumable_live_checks",
                         return_value=dict(benign_checks)),
            patch.object(autonomous, "_run_resumable_ssrf_checks",
                         return_value=dict(benign_checks)),
            patch.object(autonomous, "_run_resumable_fixture_validators",
                         return_value={
                             "status": "FIXTURE_NOT_CONFIGURED", "checks_run": 0,
                             "results": [], "readiness": {}, "classes_attempted": [],
                             "fixture_requests": 0,
                         }),
            patch.object(autonomous, "_run_resumable_browser_recon", return_value={
                "status": "COMPLETED", "pages_rendered": 1, "endpoints_discovered": 0,
                "allowed_requests": 1, "coverage_complete": True,
                "cycle_complete": True, "pages": [],
            }),
            # Partial progress (2 of 5 components): the executor advances the
            # component cursor without completing the hypothesis traversal,
            # so the completed-cycle cursor reset does not fire this cycle.
            patch.object(autonomous, "execute_chain_revalidation", return_value={
                "status": "COMPONENTS_REVALIDATED", "results": [],
                "components_revalidated": 2, "candidate_components": 5,
                "next_offset": 2, "cycle_complete": False, "coverage_complete": False,
                "inventory_digest": "executor-digest", "cursor_state": {},
            }),
            patch.object(autonomous, "run_approved_chain_edge_fixtures", return_value={
                "status": "NO_PROVEN_EDGES", "checks_run": 0, "results": [],
                "coverage_complete": True, "cycle_complete": True,
                "inventory_digest": "", "candidate_edges": 0,
            }),
            patch.object(autonomous, "_nuclei_stage_enabled", return_value=False),
            patch.object(autonomous, "public_poc_patterns", return_value=[]),
        ]
        started = [patcher.start() for patcher in patches]
        mocks = (started[0], started[5], started[6], started[1])
        manager = Mock()
        manager.attach_mock(mocks[0], "scan")
        manager.attach_mock(mocks[1], "browser")
        manager.attach_mock(mocks[2], "chain")
        return mocks, patches, manager

    def _first_call_index(self, manager, name, start=0):
        for index in range(start, len(manager.mock_calls)):
            if manager.mock_calls[index][0] == name:
                return index
        return -1

    def test_repeated_deferrals_then_capacity_executes_from_persisted_state(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_chain_candidates(HANDLE, [dict(CHAIN_TASK)])
            mocks, patches, manager = self._harness()
            scan_mock, browser_mock, executor_mock, _ai_mock = mocks
            try:
                # Cycle 1: both heavy stages guard-deferred at their late
                # measurement points. Deterministic surface discovery runs,
                # deferrals are recorded durably, seeds are persisted, and
                # neither cursor advances.
                outcome = self._run_cycle(
                    memory, mocks,
                    deferred={"browser_recon", "chain_component_revalidation"},
                    observations=SEED_OBSERVATIONS,
                )
                self.assertEqual(outcome["status"], "PROCESSED")
                self.assertEqual(scan_mock.call_count, 1)
                self.assertEqual(browser_mock.call_count, 0)
                self.assertEqual(executor_mock.call_count, 0)
                browser_row = memory.stage_deferral(HANDLE, "browser_recon")
                chain_row = memory.stage_deferral(HANDLE, "chain_component_revalidation")
                self.assertEqual(browser_row["count"], 1)
                self.assertEqual(chain_row["count"], 1)
                self.assertIn("stage=browser_recon", browser_row["reason"])
                self.assertIn("stage=chain_component_revalidation", chain_row["reason"])
                self.assertEqual(memory.browser_seeds(HANDLE), EXPECTED_SEEDS)
                chain_cursor = memory.work_cursor_for(HANDLE, "chain_components")
                self.assertEqual(int(chain_cursor.get("next_offset", 0) or 0), 0)

                # Cycle 2: still no capacity. The early window now attempts
                # both stages at cycle start, is deferred again exactly once
                # per stage (no double counting), and nothing executes.
                outcome = self._run_cycle(
                    memory, mocks,
                    deferred={"browser_recon", "chain_component_revalidation"},
                    observations=SEED_OBSERVATIONS,
                )
                self.assertEqual(outcome["status"], "PROCESSED")
                self.assertEqual(scan_mock.call_count, 2)
                self.assertEqual(browser_mock.call_count, 0)
                self.assertEqual(executor_mock.call_count, 0)
                self.assertEqual(memory.stage_deferral(HANDLE, "browser_recon")["count"], 2)
                self.assertEqual(
                    memory.stage_deferral(HANDLE, "chain_component_revalidation")["count"], 2)
                chain_cursor = memory.work_cursor_for(HANDLE, "chain_components")
                self.assertEqual(int(chain_cursor.get("next_offset", 0) or 0), 0)

                # Cycle 3: capacity available. Both starved stages execute
                # exactly once, at cycle start (before surface discovery),
                # browser from persisted seeds and chain from persisted
                # candidates. Deferrals clear; the chain cursor advances to
                # the executor's returned offset; discovery still runs.
                marker = len(manager.mock_calls)
                outcome = self._run_cycle(memory, mocks, deferred=set())
                self.assertEqual(outcome["status"], "PROCESSED")
                self.assertEqual(browser_mock.call_count, 1)
                self.assertEqual(executor_mock.call_count, 1)
                self.assertEqual(scan_mock.call_count, 3)
                browser_scan_arg = browser_mock.call_args_list[0].args[2]
                self.assertEqual(browser_scan_arg, {"observations": EXPECTED_SEEDS})
                self.assertLess(
                    self._first_call_index(manager, "browser", marker),
                    self._first_call_index(manager, "scan", marker))
                self.assertLess(
                    self._first_call_index(manager, "chain", marker),
                    self._first_call_index(manager, "scan", marker))
                browser_after = memory.stage_deferral(HANDLE, "browser_recon")
                chain_after = memory.stage_deferral(
                    HANDLE, "chain_component_revalidation")
                self.assertEqual(browser_after.get("count", 0), 0)
                self.assertEqual(browser_after.get("total_count"), 2)
                self.assertEqual(chain_after.get("count", 0), 0)
                self.assertEqual(chain_after.get("total_count"), 2)
                chain_cursor = memory.work_cursor_for(HANDLE, "chain_components")
                self.assertEqual(int(chain_cursor.get("next_offset", 0) or 0), 2)
            finally:
                for patcher in reversed(patches):
                    patcher.stop()

    def test_early_browser_window_uses_configured_raw_floor_not_override(self):
        """Regression: PR #385 review -- the early window must not weaken the
        configured raw-memory reserve.

        Headroom is fabricated at 220MB: above the old hardcoded 192MB
        override (which would have admitted the early attempt) but below
        the configured 256MB raw floor. With the override gone, the real
        guard must defer, record the configured reason, and never execute
        browser recon -- exactly like normal late admission.
        """
        from hunter350 import resource_guard

        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_browser_seeds(HANDLE, SEED_OBSERVATIONS)
            memory.record_stage_deferral(HANDLE, "browser_recon", "seeded starvation")
            memory.record_stage_deferral(HANDLE, "browser_recon", "seeded starvation")
            mocks, patches, _manager = self._harness()
            scan_mock, browser_mock, executor_mock, ai_mock = mocks
            scan_mock.return_value = self._scan_result(list(SEED_OBSERVATIONS))
            ai_mock.return_value = {
                "status": "ANALYZED", "provider": "stub", "recommendations": [],
                "provider_attempts": {}, "provider_errors": {}, "errors": [],
                "coverage_complete": True, "endpoint_count": 0,
                "next_offset": 0, "candidate_endpoints": 0,
            }
            pressure = {
                "limit_mb": 512, "working_set_mb": 292,  # headroom == 220MB
                "current_mb": 292, "effective_current_mb": 292,
                "available_mb": 220, "effective_available_mb": 220,
                "cpu_fraction": 0.0,
            }
            env = {
                "HUNTER350_BROWSER_ENABLED": "true",
                "HUNTER350_RESOURCE_GUARD_RAW_MEMORY_FLOOR_MB": "256",
                "HUNTER350_RESOURCE_GUARD_MEMORY_CEILING_MB": "0",
                "HUNTER350_RESOURCE_GUARD_MEMORY_FLOOR_MB": "0",
                "HUNTER350_RESOURCE_GUARD_CPU_CEILING": "0",
            }
            resource_guard.reset_resource_guard_state()
            try:
                with (
                    patch.object(autonomous, "heavy_stage_deferred",
                                 resource_guard.heavy_stage_deferred),
                    patch.object(resource_guard, "measure_pressure",
                                 return_value=dict(pressure)),
                    patch.dict(os.environ, env),
                    redirect_stdout(StringIO()),
                ):
                    outcome = autonomous._research_program(
                        memory, dict(PROGRAM), 1, 1, 1)
            finally:
                resource_guard.reset_resource_guard_state()
                for patcher in reversed(patches):
                    patcher.stop()
            self.assertEqual(outcome["status"], "PROCESSED")
            self.assertEqual(scan_mock.call_count, 1)  # unrelated work continues
            # 220MB headroom < configured 256MB floor: no execution. The old
            # raw_floor_mb=192 override would have admitted it here.
            self.assertEqual(browser_mock.call_count, 0)
            self.assertEqual(executor_mock.call_count, 0)
            row = memory.stage_deferral(HANDLE, "browser_recon")
            self.assertEqual(row["count"], 3)  # early record only, no double count
            self.assertIn("raw_floor=256MB", row["reason"])

    def test_unstarved_stages_keep_late_cycle_order_and_execute_once(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_chain_candidates(HANDLE, [dict(CHAIN_TASK)])
            mocks, patches, manager = self._harness()
            _scan_mock, browser_mock, executor_mock, _ai_mock = mocks
            try:
                outcome = self._run_cycle(memory, mocks, deferred=set())
                self.assertEqual(outcome["status"], "PROCESSED")
                self.assertEqual(browser_mock.call_count, 1)
                self.assertEqual(executor_mock.call_count, 1)
                # Without persisted starvation the historical order stands:
                # surface discovery (and its fresh observations) precedes
                # browser recon; no early window fires.
                self.assertLess(
                    self._first_call_index(manager, "scan"),
                    self._first_call_index(manager, "browser"))
                self.assertEqual(memory.stage_deferral(HANDLE, "browser_recon"), {})
                self.assertEqual(
                    memory.stage_deferral(HANDLE, "chain_component_revalidation"), {})
            finally:
                for patcher in reversed(patches):
                    patcher.stop()

    def test_server_rate_limits_are_not_resource_deferrals(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_chain_candidates(HANDLE, [dict(CHAIN_TASK)])
            memory.set_work_rate_limit(HANDLE, "browser_recon", 60, "HTTP_BROWSER_RATE_LIMIT")
            memory.set_work_rate_limit(
                HANDLE, "chain_components", 60, "HTTP_CHAIN_COMPONENT_RATE_LIMIT")
            mocks, patches, _manager = self._harness()
            scan_mock, browser_mock, executor_mock, _ai_mock = mocks
            try:
                outcome = self._run_cycle(memory, mocks, deferred=set())
                self.assertEqual(outcome["status"], "PROCESSED")
                self.assertEqual(scan_mock.call_count, 1)  # unrelated work continues
                self.assertEqual(browser_mock.call_count, 0)
                self.assertEqual(executor_mock.call_count, 0)
                # Server backoff is governed by the rate-limit ledger only;
                # it must never inflate resource-deferral accounting.
                self.assertEqual(memory.stage_deferral(HANDLE, "browser_recon"), {})
                self.assertEqual(
                    memory.stage_deferral(HANDLE, "chain_component_revalidation"), {})
                chain_cursor = memory.work_cursor_for(HANDLE, "chain_components")
                self.assertEqual(int(chain_cursor.get("next_offset", 0) or 0), 0)
            finally:
                for patcher in reversed(patches):
                    patcher.stop()

    def test_freepi_cooldown_does_not_block_deterministic_stages(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_chain_candidates(HANDLE, [dict(CHAIN_TASK)])
            mocks, patches, _manager = self._harness()
            scan_mock, browser_mock, executor_mock, _ai_mock = mocks
            try:
                outcome = self._run_cycle(
                    memory, mocks, deferred=set(), ai_status="ALL_PROVIDERS_COOLDOWN")
                self.assertEqual(outcome["status"], "PROCESSED")
                self.assertEqual(scan_mock.call_count, 1)
                self.assertEqual(browser_mock.call_count, 1)
                self.assertEqual(executor_mock.call_count, 1)
                self.assertEqual(memory.stage_deferral(HANDLE, "browser_recon"), {})
                self.assertEqual(
                    memory.stage_deferral(HANDLE, "chain_component_revalidation"), {})
            finally:
                for patcher in reversed(patches):
                    patcher.stop()


if __name__ == "__main__":
    unittest.main()
