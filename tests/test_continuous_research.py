"""Regression tests for continuous scheduling and deferred AI work."""
import tempfile
import unittest
from pathlib import Path

from hunter350.research_memory import ResearchMemory
from hunter350.research_intelligence import _class_ucb_score, prioritize_tasks


class ContinuousResearchTests(unittest.TestCase):
    def test_recently_processed_program_remains_due(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            program = {"handle": "sample-program", "name": "Sample"}
            memory.record_program(program, "SCAN_COMPLETED", 1)
            self.assertTrue(memory.program_due("sample-program", 24))
            self.assertTrue(memory.program_due("sample-program", 168))

    def test_program_queue_cursor_persists_across_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.set_program_queue_cursor("policy-skipped-program")
            restarted = ResearchMemory(path)
            self.assertEqual(restarted.program_queue_cursor(), "policy-skipped-program")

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


    def test_clean_program_recheck_window_defers_only_recent_completed_clean_runs(self):
        from datetime import datetime, timedelta, timezone
        from hunter350.adaptive_research import filter_programs_in_recheck_cooldown

        now = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
        programs = [{"handle": name} for name in ("clean", "interrupted", "finding", "expired", "bad-date")]
        state = {"programs": {
            "clean": {"last_status": "NO_REPORTABLE_FINDING",
                      "next_review_after": (now + timedelta(hours=4)).isoformat()},
            "interrupted": {"last_status": "PROGRAM_INTERRUPTED",
                            "next_review_after": (now + timedelta(hours=4)).isoformat()},
            "finding": {"last_status": "EVIDENCE_BACKED_FINDING",
                        "next_review_after": (now + timedelta(hours=4)).isoformat()},
            "expired": {"last_status": "NO_REPORTABLE_FINDING",
                        "next_review_after": (now - timedelta(minutes=1)).isoformat()},
            "bad-date": {"last_status": "NO_REPORTABLE_FINDING",
                         "next_review_after": "not-a-timestamp"},
        }}
        due = filter_programs_in_recheck_cooldown(programs, state, now=now)
        self.assertEqual([row["handle"] for row in due],
                         ["interrupted", "finding", "expired", "bad-date"])

    def test_clean_review_schedule_persists_and_expires(self):
        from datetime import datetime, timedelta, timezone
        from hunter350.adaptive_research import filter_programs_in_recheck_cooldown

        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            memory.record_program({"handle": "clean-program"}, "NO_REPORTABLE_FINDING", 3)
            next_review = memory.schedule_program_review("clean-program", 2)
            restarted = ResearchMemory(path)
            row = restarted.state["programs"]["clean-program"]
            self.assertEqual(row["last_status"], "NO_REPORTABLE_FINDING")
            self.assertEqual(row["next_review_after"], next_review)
            programs = [{"handle": "clean-program"}, {"handle": "new-program"}]
            before = filter_programs_in_recheck_cooldown(
                programs, restarted.state,
                now=datetime.now(timezone.utc),
            )
            self.assertEqual([item["handle"] for item in before], ["new-program"])
            after = filter_programs_in_recheck_cooldown(
                programs, restarted.state,
                now=datetime.now(timezone.utc) + timedelta(hours=3),
            )
            self.assertEqual([item["handle"] for item in after],
                             ["clean-program", "new-program"])


    def test_bounded_coverage_requires_successful_triage_and_all_chain_components(self):
        from hunter350.adaptive_research import bounded_research_complete

        base = {
            "scope_cycle_complete": True,
            "ai_status": "ANALYZED",
            "feedback_ai_status": "ANALYZED",
            "evidence_gate_complete": True,
            "phase_statuses": ["COMPLETED", "NO_CHAIN_COMPONENTS"],
            "chain_execution": {
                "status": "COMPONENTS_REVALIDATED",
                "candidate_components": 2,
                "components_revalidated": 2,
                "results": [{"status": "COMPLETED"}, {"status": "COMPLETED"}],
            },
        }
        self.assertTrue(bounded_research_complete(**base))

        partial_chain = dict(base)
        partial_chain["chain_execution"] = {
            **base["chain_execution"], "candidate_components": 3,
        }
        self.assertFalse(bounded_research_complete(**partial_chain))

        failed_component = dict(base)
        failed_component["chain_execution"] = {
            **base["chain_execution"],
            "results": [{"status": "REVALIDATION_ERROR"}, {"status": "COMPLETED"}],
        }
        self.assertFalse(bounded_research_complete(**failed_component))

        ai_deferred = dict(base, feedback_ai_status="ALL_PROVIDERS_COOLDOWN")
        self.assertFalse(bounded_research_complete(**ai_deferred))

        browser_failed = dict(base, phase_statuses=["BROWSER_ERROR"])
        self.assertFalse(bounded_research_complete(**browser_failed))

        incomplete_scope = dict(base, scope_cycle_complete=False)
        self.assertFalse(bounded_research_complete(**incomplete_scope))


if __name__ == "__main__":
    unittest.main()
