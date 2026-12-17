"""Regression tests for continuous scheduling and deferred AI work."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.research_intelligence import _class_ucb_score, prioritize_tasks
from hunter350.research_memory import ResearchMemory


class ContinuousResearchTests(unittest.TestCase):
    def test_throughput_settings_without_explicit_ceiling_accept_large_pages(self):
        import os
        from unittest.mock import patch

        from hunter350.autonomous import _positive_int
        with patch.dict(os.environ, {"HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE": "2500"}):
            self.assertEqual(_positive_int("HUNTER350_NUCLEI_MAX_TARGETS_PER_CYCLE", 100, 1), 2500)
        with patch.dict(os.environ, {"HUNTER350_MAX_CHAIN_HYPOTHESES_PER_CYCLE": "750"}):
            self.assertEqual(_positive_int("HUNTER350_MAX_CHAIN_HYPOTHESES_PER_CYCLE", 250, 1), 750)

    def test_active_request_delay_uses_program_rate_policy_without_hidden_one_rps_cap(self):
        import os
        from unittest.mock import patch

        from hunter350.autonomous import _program_request_delay
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_RATE_LIMIT": "10",
            "HUNTER350_REQUEST_DELAY": "0.1",
        }):
            self.assertAlmostEqual(
                _program_request_delay({"policy_text": "no more than 2 requests per second"}),
                0.5,
            )
            self.assertAlmostEqual(_program_request_delay({}), 0.1)
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_RATE_LIMIT": "10",
            "HUNTER350_REQUEST_DELAY": "2",
        }):
            self.assertAlmostEqual(_program_request_delay({}), 2.0)

    def test_program_discovery_cache_avoids_one_second_hackerone_polling_and_expires(self):
        import os
        from unittest.mock import patch

        from hunter350 import autonomous
        autonomous._PROGRAM_DISCOVERY_CACHE = None
        autonomous._PROGRAM_DISCOVERY_CACHE_AT = 0.0
        try:
            with patch.dict(os.environ, {"HUNTER350_PROGRAM_DISCOVERY_TTL_SECONDS": "60"}), \
                 patch.object(autonomous, "discover_programs", return_value=[
                     {"handle": "sample-program", "policy": "automated testing allowed"}
                 ]) as discover, \
                 patch.object(autonomous.time, "monotonic", side_effect=[100.0, 120.0, 161.0]):
                first = autonomous._discover_program_inventory()
                first[0]["handle"] = "mutated-copy"
                second = autonomous._discover_program_inventory()
                self.assertEqual(second[0]["handle"], "sample-program")
                self.assertEqual(discover.call_count, 1)
                third = autonomous._discover_program_inventory()
                self.assertEqual(third[0]["handle"], "sample-program")
                self.assertEqual(discover.call_count, 2)
        finally:
            autonomous._PROGRAM_DISCOVERY_CACHE = None
            autonomous._PROGRAM_DISCOVERY_CACHE_AT = 0.0

    def test_program_discovery_cache_never_uses_stale_policy_after_refresh_failure(self):
        import os
        from unittest.mock import patch

        from hunter350 import autonomous
        autonomous._PROGRAM_DISCOVERY_CACHE = None
        autonomous._PROGRAM_DISCOVERY_CACHE_AT = 0.0
        try:
            with patch.dict(os.environ, {"HUNTER350_PROGRAM_DISCOVERY_TTL_SECONDS": "1"}), \
                 patch.object(autonomous, "discover_programs", side_effect=[
                     [{"handle": "sample-program", "policy": "automated testing allowed"}],
                     RuntimeError("API unavailable"),
                 ]), \
                 patch.object(autonomous.time, "monotonic", side_effect=[10.0, 12.0]):
                self.assertEqual(len(autonomous._discover_program_inventory()), 1)
                with self.assertRaisesRegex(RuntimeError, "API unavailable"):
                    autonomous._discover_program_inventory()
        finally:
            autonomous._PROGRAM_DISCOVERY_CACHE = None
            autonomous._PROGRAM_DISCOVERY_CACHE_AT = 0.0

    def test_recently_processed_program_remains_due(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "sample-program", "name": "Sample"}
            memory.record_program(program, "SCAN_COMPLETED", 1)
            self.assertTrue(memory.program_due("sample-program", 24))
            self.assertTrue(memory.program_due("sample-program", 168))

    def test_rate_limits_are_isolated_by_phase_and_persist_across_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_work_rate_limit("sample-program", "live_validation", 120, "HTTP_429")
            restarted = ResearchMemory(path)
            self.assertTrue(restarted.work_rate_limited("sample-program", "live_validation"))
            self.assertFalse(restarted.work_rate_limited("sample-program", "browser_recon"))
            self.assertFalse(restarted.program_rate_limited("sample-program"))

    def test_program_queue_cursor_persists_across_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_program_queue_cursor("policy-skipped-program")
            restarted = ResearchMemory(path)
            self.assertEqual(restarted.program_queue_cursor(), "policy-skipped-program")

    def test_incomplete_ai_page_does_not_starve_other_due_programs(self):
        from hunter350.autonomous import _select_due_programs

        class Memory:
            def __init__(self):
                self.cursor = "a"

            def rank_programs(self, programs):
                return list(programs)

            def program_queue_cursor(self):
                return self.cursor

            def program_rate_limited(self, _handle):
                return False

            def scope_cursor_for(self, handle):
                if handle == "a":
                    return {"scope_digest": "stable-digest", "cycle_complete": False}
                return {}

        memory = Memory()
        programs = [{"handle": name} for name in ("a", "b", "c")]
        selected, due, _ = _select_due_programs(memory, programs)
        self.assertEqual([row["handle"] for row in due], ["b", "c", "a"])
        self.assertEqual([row["handle"] for row in selected], ["b", "c", "a"])
        memory.cursor = "b"
        selected, _, _ = _select_due_programs(memory, programs)
        self.assertEqual([row["handle"] for row in selected], ["c", "a", "b"])

    def test_queue_rotation_advances_past_policy_skipped_programs(self):
        from hunter350.adaptive_research import rotate_due_programs
        due = [{"handle": name} for name in ("a", "b", "c", "d", "e", "f")]
        first = rotate_due_programs(due, "")[:3]
        self.assertEqual([row["handle"] for row in first], ["a", "b", "c"])
        second = rotate_due_programs(due, "c")[:3]
        self.assertEqual([row["handle"] for row in second], ["d", "e", "f"])
        third = rotate_due_programs(due, "f")[:3]
        self.assertEqual([row["handle"] for row in third], ["a", "b", "c"])

    def test_attempted_programs_rotate_even_when_some_are_policy_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            programs = [{"handle": name, "name": name} for name in ("a", "b", "c", "d", "e")]
            first_batch = memory.rank_programs(programs)[:3]
            self.assertEqual([row["handle"] for row in first_batch], ["a", "b", "c"])

            # Simulate two policy skips and one completed program. All attempts
            # must move behind untouched programs, regardless of outcome.
            for row in first_batch:
                memory.mark_program_attempted(row["handle"])
            memory.record_program(first_batch[-1], "SCAN_COMPLETED", 1)

            restarted = ResearchMemory(path)
            second_batch = restarted.rank_programs(programs)[:2]
            self.assertEqual([row["handle"] for row in second_batch], ["d", "e"])

            for row in second_batch:
                restarted.mark_program_attempted(row["handle"])
            next_batch = ResearchMemory(path).rank_programs(programs)[:3]
            self.assertEqual([row["handle"] for row in next_batch], ["a", "b", "c"])

    def test_deferred_ai_task_survives_restart_and_clears_on_success(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.record_ai_pending("sample-program", "PRIMARY_ANALYSIS_PENDING",
                                     {"status": "ALL_PROVIDERS_COOLDOWN"})
            restarted = ResearchMemory(path)
            tasks = restarted.pending_ai_tasks()
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0]["program"], "sample-program")
            self.assertEqual(tasks[0]["phase"], "PRIMARY_ANALYSIS_PENDING")
            restarted.complete_ai_pending("sample-program")
            self.assertEqual(ResearchMemory(path).pending_ai_tasks(), [])

    def test_primary_and_feedback_pending_phases_are_independent(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.record_ai_pending("sample-program", "PRIMARY_ANALYSIS_PENDING",
                                     {"status": "ALL_PROVIDERS_COOLDOWN"})
            memory.record_ai_pending("sample-program", "FEEDBACK_ANALYSIS_PENDING",
                                     {"status": "ALL_PROVIDERS_FAILED"})
            memory.complete_ai_pending("sample-program", "FEEDBACK_ANALYSIS_PENDING")
            restarted = ResearchMemory(path)
            tasks = restarted.pending_ai_tasks()
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0]["program"], "sample-program")
            self.assertEqual(tasks[0]["phase"], "PRIMARY_ANALYSIS_PENDING")
            restarted.complete_ai_pending("sample-program", "PRIMARY_ANALYSIS_PENDING")
            self.assertEqual(ResearchMemory(path).pending_ai_tasks(), [])


    def test_class_validation_outcomes_persist_as_bandit_history(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            result = memory.record_validation_outcomes("sample-program", [
                {"check": "CORS_PREFLIGHT", "status": "COMPLETED",
                 "allow_origin": "https://hunter350.invalid", "signals": ["origin-reflected"]},
                {"check": "APPROVED_CLASS_FIXTURE_SQL_INJECTION", "status": "FIXTURE_PROOF_CAPTURED",
                 "proof_status": "EVIDENCE_CAPTURED"},
                {"check": "OPEN_REDIRECT_CANARY", "status": "SKIPPED_SCOPE_RECHECK"},
            ])
            self.assertEqual(result["recorded_attempts"], 2)
            stats = ResearchMemory(path).class_research_stats("sample-program")
            self.assertEqual(stats["_total_attempts"], 2)
            self.assertEqual(stats["cors"]["signal_count"], 1)
            self.assertEqual(stats["sql_injection"]["proof_count"], 1)


    def test_ucb_rewards_evidence_but_explores_untested_classes(self):
        unseen = _class_ucb_score("cors", {"_total_attempts": 50})
        repeatedly_tested = _class_ucb_score(
            "cors", {"_total_attempts": 50,
                     "cors": {"attempts": 25, "reward_sum": 2.5}},
        )
        self.assertGreater(unseen, repeatedly_tested)
        self.assertGreaterEqual(unseen, 0)
        self.assertLessEqual(unseen, 100)

    def test_priority_formula_prefers_confident_testable_hypotheses(self):
        tasks = [
            {"endpoint": "https://example.com/a", "class": "cors",
             "severity": "unrated", "confidence": "low", "adapter": None},
            {"endpoint": "https://example.com/b", "class": "cors",
             "severity": "medium", "confidence": "high", "adapter": "cors_preflight",
             "query_parameter_names": ["origin", "next"]},
        ]
        ranked = prioritize_tasks(tasks)
        self.assertEqual(ranked[0]["endpoint"], "https://example.com/b")
        self.assertIn("UCB exploration", ranked[0]["research_priority_reason"])

    def test_scope_cursor_persists_and_advances_across_restart(self):

        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            saved = memory.set_scope_cursor("sample-program", "scope-a", 20, 53)
            self.assertEqual(saved["next_offset"], 20)
            restarted = ResearchMemory(path)
            cursor = restarted.scope_cursor_for("sample-program")
            self.assertEqual(cursor["scope_digest"], "scope-a")
            self.assertEqual(cursor["next_offset"], 20)
            restarted.set_scope_cursor("sample-program", "scope-a", 40, 53)
            self.assertEqual(ResearchMemory(path).scope_cursor_for("sample-program")["next_offset"], 40)

    def test_scope_cursor_resets_after_inventory_change_and_completion(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_scope_cursor("sample-program", "scope-a", 40, 53)
            memory.set_scope_cursor("sample-program", "scope-b", 20, 30)
            cursor = ResearchMemory(path).scope_cursor_for("sample-program")
            self.assertEqual(cursor["scope_digest"], "scope-b")
            self.assertEqual(cursor["next_offset"], 20)
            memory.set_scope_cursor("sample-program", "scope-b", 30, 30, cycle_complete=True)
            self.assertEqual(ResearchMemory(path).scope_cursor_for("sample-program")["next_offset"], 0)


    def test_engine_pages_every_eligible_target_without_starvation(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        from hunter350 import engine

        assets = [
            SimpleNamespace(
                scope_reference=f"scope-{index}", identifier=f"asset-{index}",
                asset_type="URL", eligible_for_submission=True,
                eligible_for_bounty=True, instruction="", max_severity="high",
                url=f"https://asset-{index}.example",
            )
            for index in range(5)
        ]
        raw = list(range(5))

        def make_asset(item, _handle):
            return assets[item]

        def targets(asset):
            return [asset.url]

        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=raw), \
             patch.object(engine, "scope_asset_from_api", side_effect=make_asset), \
             patch.object(engine, "_automation_prohibited", return_value=False), \
             patch.object(engine, "observation_targets", side_effect=targets), \
             patch.object(engine, "observe_url", side_effect=lambda url: {"url": url, "status": 200}), \
             patch.object(engine, "discover_surface", return_value={"requests": 0, "endpoints": []}), \
             patch("hunter350.terminal.run_terminal_recon", return_value={"commands": []}), \
             patch.object(engine.time, "sleep"):
            first = engine.scan_program({"handle": "sample-program", "policy": "allowed", "research_eligible": True},
                                        max_assets=2)
            second = engine.scan_program({"handle": "sample-program", "policy": "allowed", "research_eligible": True},
                                         max_assets=2, asset_offset=first["scope_coverage"]["next_offset"],
                                         asset_cursor_digest=first["scope_coverage"]["scope_digest"])
            third = engine.scan_program({"handle": "sample-program", "policy": "allowed", "research_eligible": True},
                                        max_assets=2, asset_offset=second["scope_coverage"]["next_offset"],
                                        asset_cursor_digest=second["scope_coverage"]["scope_digest"])

        scanned = first["scanned"] + second["scanned"] + third["scanned"]
        self.assertEqual(scanned, [asset.url for asset in assets])
        self.assertTrue(third["scope_coverage"]["cycle_complete"])
        self.assertEqual(third["scope_coverage"]["next_offset"], 0)

    def test_legacy_pending_task_remains_readable_and_clearable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "research.json"
            memory = ResearchMemory(str(path))
            memory.state["ai_pending"] = {
                "legacy-program": {"phase": "PRIMARY_ANALYSIS_PENDING", "attempts": 2}
            }
            memory.save()
            restarted = ResearchMemory(str(path))
            self.assertEqual(restarted.pending_ai_tasks()[0]["program"], "legacy-program")
            restarted.complete_ai_pending("legacy-program", "PRIMARY_ANALYSIS_PENDING")
            self.assertEqual(ResearchMemory(str(path)).pending_ai_tasks(), [])


    def test_zero_offset_scope_cursor_can_remain_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            saved = memory.set_scope_cursor(
                "sample-program", "scope-digest", 0, 53, cycle_complete=False,
            )
            self.assertFalse(saved["cycle_complete"])
            restarted = ResearchMemory(path)
            self.assertFalse(restarted.scope_cursor_for("sample-program")["cycle_complete"])
            self.assertEqual(restarted.scope_cursor_for("sample-program")["next_offset"], 0)

    def test_phase_work_cursor_resumes_and_resets_when_inventory_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_work_cursor("sample-program", "live_validation",
                                   "digest-a", 40, 120)
            restarted = ResearchMemory(path)
            cursor = restarted.work_cursor_for("sample-program", "live_validation", "digest-a")
            self.assertEqual(cursor["next_offset"], 40)
            self.assertEqual(restarted.work_cursor_for(
                "sample-program", "live_validation", "digest-b"), {})
            restarted.set_work_cursor("sample-program", "live_validation",
                                      "digest-a", 120, 120, cycle_complete=True)
            self.assertTrue(ResearchMemory(path).work_cursor_for(
                "sample-program", "live_validation", "digest-a")["cycle_complete"])

    def test_live_validation_queue_includes_wordlist_candidates(self):
        from hunter350.autonomous import _run_resumable_live_checks
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "sample-program", "policy": "automated scanning allowed",
                       "research_eligible": True}
            candidate = {
                "url": "https://example.com/admin", "source": "hunter350_wordlist",
                "word": "admin", "wordlist_index": 7, "scope_reference": "scope-a",
                "status": "CANDIDATE_NOT_REQUESTED",
            }
            inventory = {"observations": [{
                "url": "https://example.com/", "scope_reference": "scope-a",
                "surface_manifest": {"endpoints": [], "wordlist_candidates": [candidate]},
            }]}
            expected = {"status": "COMPLETED", "results": [], "checks_run": 2,
                        "coverage_complete": True, "cycle_complete": True,
                        "candidate_endpoints": 1, "processed_endpoints": 1,
                        "inventory_digest": "digest", "next_offset": 0}
            with patch("hunter350.autonomous.run_autonomous_live_checks",
                       return_value=expected) as runner:
                outcome = _run_resumable_live_checks(
                    memory, program, inventory, phase="live_validation",
                    max_checks=40, delay=0,
                )
            passed = runner.call_args.args[1]
            queued = passed["observations"][0]["surface_manifest"]["endpoints"]
            self.assertEqual(len(queued), 1)
            self.assertTrue(queued[0]["wordlist_candidate"])
            self.assertEqual(queued[0]["declared_methods"], ["GET", "HEAD"])
            self.assertEqual(outcome["cycle_complete"], True)

    def test_rate_limited_wordlist_candidate_prevents_surface_page_acknowledgement(self):
        from hunter350.autonomous import _run_resumable_live_checks
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "sample-program", "policy": "automated scanning allowed",
                       "research_eligible": True}
            candidate = {"url": "https://example.com/admin",
                         "source": "hunter350_wordlist", "scope_reference": "scope-a"}
            inventory = {"observations": [{
                "url": "https://example.com/", "scope_reference": "scope-a",
                "surface_manifest": {"endpoints": [], "wordlist_candidates": [candidate]},
            }]}
            with patch.object(
                memory, "work_rate_limited",
                side_effect=lambda *args, **kwargs: bool(kwargs.get("asset")),
            ):
                outcome = _run_resumable_live_checks(
                    memory, program, inventory, phase="live_validation",
                    max_checks=40, delay=0,
                )
            self.assertFalse(outcome["cycle_complete"])
            self.assertFalse(outcome["coverage_complete"])
            self.assertEqual(outcome["rate_limited_assets"], 1)

    def test_surface_cursors_persist_wordlist_progress_and_reset_on_inventory_change(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_surface_cursor(
                "sample-program", "asset-key", "digest-a",
                {"script_offset": 3, "openapi_offset": 1, "endpoint_offset": 50,
                 "wordlist_offset": 12500, "wordlist_digest": "a" * 64},
            )
            restarted = ResearchMemory(path)
            cursor = restarted.surface_cursor_for("sample-program", "asset-key", "digest-a")
            self.assertEqual(cursor["cursor"]["script_offset"], 3)
            self.assertEqual(cursor["cursor"]["endpoint_offset"], 50)
            self.assertEqual(cursor["cursor"]["wordlist_offset"], 12500)
            self.assertEqual(cursor["cursor"]["wordlist_digest"], "a" * 64)
            restarted.set_surface_cursor(
                "sample-program", "asset-key", "digest-a",
                {"script_offset": 4, "openapi_offset": 2, "endpoint_offset": 0,
                 "wordlist_offset": 119600, "wordlist_digest": "a" * 64},
                complete=True,
            )
            completed = ResearchMemory(path).surface_cursor_for(
                "sample-program", "asset-key", "digest-a"
            )
            self.assertEqual(completed["cursor"]["wordlist_offset"], 0)
            self.assertEqual(restarted.surface_cursor_for(
                "sample-program", "asset-key", "digest-b"), {})

    def test_terminal_wordlist_offset_survives_completion_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_surface_cursor(
                "sample-program", "asset-key", "inventory",
                {"script_offset": 0, "openapi_offset": 0, "endpoint_offset": 0,
                 "wordlist_offset": 119600, "wordlist_digest": "b" * 64},
                complete=False,
            )
            cursor = ResearchMemory(path).surface_cursor_for(
                "sample-program", "asset-key", "inventory"
            )
            self.assertEqual(cursor["cursor"]["wordlist_offset"], 119600)
            self.assertEqual(cursor["cursor"]["wordlist_digest"], "b" * 64)

    def test_ai_hypotheses_survive_restart_for_later_chain_research(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.record_ai_hypotheses("sample-program", [{
                "endpoint": "https://example.com/api/users",
                "scope_reference": "scope-a",
                "class": "idor",
                "severity": "high",
                "priority": "P1",
                "query_parameter_names": ["user_id"],
                "proof_status": "EVIDENCE_CAPTURED",
            }])
            restarted = ResearchMemory(path)
            hypotheses = restarted.ai_hypothesis_tasks("sample-program")
            self.assertEqual(len(hypotheses), 1)
            self.assertEqual(hypotheses[0]["scope_reference"], "scope-a")
            self.assertEqual(hypotheses[0]["class"], "idor")
            self.assertEqual(hypotheses[0]["proof_status"], "NOT_PROVEN")

    def test_program_inventory_is_not_evicted_at_a_fixed_count(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            for index in range(2005):
                memory.record_program(
                    {"handle": f"program-{index}", "name": f"Program {index}"},
                    "DISCOVERED", 0,
                )
            self.assertEqual(len(memory.state["programs"]), 2005)





    def test_chain_components_and_context_accumulate_across_scope_pages(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_chain_candidates("sample-program", [{
                "program": "sample-program", "endpoint": "https://app.example/api/users?token=secret",
                "scope_reference": "scope-a", "class": "authorization",
                "severity": "high", "declared_methods": ["GET"],
                "query_parameter_names": ["id"],
            }])
            memory.record_chain_candidates("sample-program", [{
                "program": "sample-program", "endpoint": "https://app.example/api/orders",
                "scope_reference": "scope-b", "class": "business_logic",
                "severity": "medium", "declared_methods": ["GET", "POST"],
            }])
            components = memory.chain_candidates("sample-program")
            self.assertEqual(len(components), 2)
            self.assertFalse(any("secret" in row["endpoint"] for row in components))
            self.assertEqual(
                {row["scope_reference"] for row in components},
                {"scope-a", "scope-b"},
            )

            memory.record_contextual_dependencies("sample-program", [{
                "host": "identity.vendor.example",
                "source_scope_reference": "scope-a",
                "scope_status": "OUT_OF_SCOPE",
                "context_only": True, "interaction_allowed": False,
                "source": "javascript_reference",
            }, {
                "host": "blocked.vendor.example",
                "source_scope_reference": "scope-a",
                "scope_status": "OUT_OF_SCOPE",
                "context_only": True, "interaction_allowed": True,
            }])
            context = memory.contextual_dependencies_for("sample-program")
            self.assertEqual(len(context), 1)
            self.assertEqual(context[0]["host"], "identity.vendor.example")
            self.assertFalse(context[0]["interaction_allowed"])


    def test_chain_component_revalidation_removes_stale_proof_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            wrapper = {
                "endpoint": "https://app.example/api/users",
                "scope_reference": "scope-a", "class": "authorization",
                "results": [{
                    "url": "https://app.example/api/users",
                    "class": "authorization",
                    "proof_status": "EVIDENCE_CAPTURED",
                    "evidence_package": {
                        "validator": "owned_synthetic_authorization",
                        "scope_reference": "scope-a",
                        "target": "https://app.example/api/users",
                        "evidence_artifact": "artifact-ref",
                    },
                }],
            }
            memory.record_component_proofs("sample-program", [wrapper])
            self.assertEqual(len(memory.component_proofs_for("sample-program")), 1)
            memory.record_component_proofs("sample-program", [{
                "endpoint": "https://app.example/api/users",
                "scope_reference": "scope-a", "class": "authorization",
                "results": [], "status": "COMPONENT_REVALIDATION_INCOMPLETE",
            }])
            self.assertEqual(memory.component_proofs_for("sample-program"), [])

    def test_component_proof_persistence_stores_hash_not_artifact_reference(self):
        import hashlib
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            artifact_reference = "/data/evidence/private-report.json"
            memory.record_component_proofs("sample-program", [{
                "class": "authorization",
                "target_url": "https://app.example/api/resource?access_token=secret",
                "scope_reference": "scope-a",
                "proof_status": "EVIDENCE_CAPTURED",
                "fixture_only": False,
                "evidence_package": {
                    "validator": "owned_synthetic_authorization",
                    "scope_reference": "scope-a",
                    "target": "https://app.example/api/resource",
                    "evidence_artifact": artifact_reference,
                },
            }])
            proofs = memory.component_proofs_for("sample-program")
            self.assertEqual(len(proofs), 1)
            self.assertNotIn(artifact_reference, str(proofs))
            self.assertEqual(
                proofs[0]["evidence_package"]["evidence_artifact_sha256"],
                hashlib.sha256(artifact_reference.encode()).hexdigest(),
            )
            self.assertEqual(proofs[0]["evidence_package"]["validator"], "authorization")

    def test_legacy_program_rate_limit_does_not_block_unrelated_phases(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.set_program_rate_limit("sample-program", 120, "HTTP_429")
            self.assertTrue(memory.program_rate_limited("sample-program"))
            self.assertFalse(memory.work_rate_limited("sample-program", "live_validation"))
            self.assertFalse(memory.work_rate_limited("sample-program", "browser_recon"))
            memory.set_work_rate_limit(
                "sample-program", "live_validation", 120, "HTTP_429",
                asset="https://api.example.test/users", scope_reference="scope-a",
            )
            self.assertTrue(memory.work_rate_limited(
                "sample-program", "live_validation",
                asset="https://api.example.test/orders", scope_reference="scope-a",
            ))
            self.assertFalse(memory.work_rate_limited(
                "sample-program", "browser_recon",
                asset="https://api.example.test/users", scope_reference="scope-a",
            ))

    def test_surface_cursor_persists_source_failure_recovery_state(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            failure_key = "a" * 64
            memory.set_surface_cursor(
                "sample-program", "asset-key", "b" * 64,
                {"script_offset": 3, "openapi_offset": 1, "endpoint_offset": 5,
                 "source_failures": {
                     failure_key: {"kind": "javascript", "attempts": 2},
                     "invalid": {"kind": "bad", "attempts": 9},
                 }},
                complete=False,
            )
            restored = memory.surface_cursors_for("sample-program")["asset-key"]["cursor"]
            self.assertEqual(restored["script_offset"], 3)
            self.assertEqual(restored["source_failures"], {
                failure_key: {"kind": "javascript", "attempts": 2},
            })

    def test_unknown_size_work_cursor_persists_json_frontier(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            row = memory.set_work_cursor(
                "sample-program", "chain_hypotheses", "a" * 64,
                2, 0, cycle_complete=False, total_items_known=False,
                cursor_state={"next_start": 1, "stack": [
                    {"node": 0, "path": [0, 1], "child_offset": 2}
                ]},
            )
            self.assertFalse(row["cycle_complete"])
            self.assertEqual(row["next_offset"], 2)
            restored = memory.work_cursor_for("sample-program", "chain_hypotheses")
            self.assertEqual(restored["cursor_state"]["stack"][0]["path"], [0, 1])
            completed = memory.set_work_cursor(
                "sample-program", "chain_hypotheses", "a" * 64,
                0, 0, cycle_complete=True, total_items_known=False,
                cursor_state={"next_start": 0, "stack": []},
            )
            self.assertTrue(completed["cycle_complete"])
            self.assertEqual(completed["next_offset"], 0)

    def test_server_rate_limit_survives_program_status_updates(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_program(
                {"handle": "sample-program", "name": "Sample"},
                "DISCOVERED", 0,
            )
            memory.set_program_rate_limit("sample-program", 120, "HTTP_429")
            self.assertTrue(memory.program_rate_limited("sample-program"))
            memory.record_program(
                {"handle": "sample-program", "name": "Sample"},
                "RESEARCH_INCOMPLETE_NO_CONCLUSION", 1,
            )
            self.assertTrue(memory.program_rate_limited("sample-program"))
            row = memory.state["programs"]["sample-program"]
            self.assertEqual(row["rate_limit_reason"], "HTTP_429")

    def test_policy_unclear_programs_do_not_consume_active_queue_slots(self):
        from hunter350.autonomous import _policy_eligible_programs
        programs = [
            {"handle": "allowed", "research_eligible": True,
             "policy": "Automated security testing is permitted within scope."},
            {"handle": "scanner-only", "research_eligible": True,
             "policy": "Scanners are configured not send more than 1 requests per second."},
            {"handle": "unclear", "research_eligible": True, "policy": "Be respectful."},
            {"handle": "manual", "research_eligible": True, "policy": "Manual testing only."},
            {"handle": "not-open", "research_eligible": False,
             "policy": "Automated security testing is permitted."},
        ]
        eligible, blocked = _policy_eligible_programs(programs)
        self.assertEqual([row["handle"] for row in eligible], ["allowed", "scanner-only"])
        self.assertEqual(blocked["POLICY_PERMISSION_UNCLEAR"], 1)
        self.assertEqual(blocked["AUTOMATION_PROHIBITED"], 1)

    def test_policy_queue_and_execution_gate_share_one_policy_interpreter(self):
        from hunter350.autonomous import (
            _policy_eligible_programs,
            _program_policy_status,
        )
        programs = [
            {"handle": "allowed", "research_eligible": True,
             "policy": "Automated security testing is permitted within scope."},
            {"handle": "unclear", "research_eligible": True, "policy": "Be respectful."},
            {"handle": "missing", "research_eligible": True, "policy": ""},
        ]
        eligible, blocked = _policy_eligible_programs(programs)
        self.assertEqual([row["handle"] for row in eligible], ["allowed"])
        self.assertEqual(_program_policy_status(eligible[0]), "AUTOMATION_ALLOWED")
        self.assertEqual(blocked["POLICY_PERMISSION_UNCLEAR"], 1)
        self.assertEqual(blocked["POLICY_MISSING"], 1)
        for row in eligible:
            self.assertIn(_program_policy_status(row), {
                "AUTOMATION_ALLOWED", "AUTOMATED_SCANNING_ALLOWED",
            })

    def test_queue_selection_processes_all_due_eligible_programs_without_legacy_cap(self):
        from hunter350.autonomous import _policy_eligible_programs, _select_due_programs
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            programs = [
                {"handle": f"allowed-{index}", "research_eligible": True,
                 "policy": "Automated security testing is permitted within scope."}
                for index in range(12)
            ]
            programs.extend([
                {"handle": f"unclear-{index}", "research_eligible": True, "policy": "Be respectful."}
                for index in range(3)
            ])
            eligible, blocked = _policy_eligible_programs(programs)
            selected, due, rate_limited = _select_due_programs(memory, eligible)
            self.assertEqual(len(due), 12)
            self.assertEqual(len(selected), 12)
            self.assertEqual(rate_limited, [])
            self.assertEqual(sum(blocked.values()), 3)
            self.assertTrue(all(row["handle"].startswith("allowed-") for row in selected))

    def test_incomplete_scope_page_does_not_block_other_due_programs(self):
        from hunter350.autonomous import _select_due_programs
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            programs = [
                {"handle": "first", "policy": "Automated security testing is permitted."},
                {"handle": "second", "policy": "Automated security testing is permitted."},
                {"handle": "third", "policy": "Automated security testing is permitted."},
            ]
            memory.set_scope_cursor("first", "scope-digest", 20, 100, cycle_complete=False)
            selected, due, _ = _select_due_programs(memory, programs)
            self.assertEqual(len(due), 3)
            self.assertEqual([row["handle"] for row in selected], [row["handle"] for row in due])
            self.assertEqual({row["handle"] for row in selected}, {"first", "second", "third"})

    def test_policy_skip_is_a_terminal_checkpoint_and_never_scans(self):
        from hunter350.autonomous import _research_program
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "unclear-program", "name": "Unclear",
                       "url": "https://hackerone.com/unclear-program", "policy": ""}
            with patch("hunter350.autonomous.scan_program") as scan:
                result = _research_program(memory, program, 1, 1, 1)
            self.assertEqual(result["status"], "SKIPPED_POLICY")
            scan.assert_not_called()
            self.assertEqual(
                memory.checkpoint_for("unclear-program")["phase"],
                "PROGRAM_SKIPPED_POLICY",
            )
            self.assertEqual(
                memory.state["programs"]["unclear-program"]["last_status"],
                "PROGRAM_SKIPPED_POLICY",
            )


if __name__ == "__main__":
    unittest.main()
