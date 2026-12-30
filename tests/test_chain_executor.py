"""Regression tests for complete in-scope chain component revalidation."""
import unittest

from hunter350.chain_executor import execute_chain_revalidation


class ChainExecutorTests(unittest.TestCase):
    def test_completed_cycle_reports_historical_work_separately_from_current_execution(self):
        from hunter350.chain_executor import completed_cycle_summary

        summary = completed_cycle_summary({
            "coverage_complete": True,
            "components_revalidated": 48,
        }, 69)

        self.assertEqual(summary["components_revalidated"], 0)
        self.assertEqual(summary["historical_components_revalidated"], 48)
        self.assertEqual(summary["components_processed"], 0)
        self.assertEqual(summary["candidate_components"], 69)
        self.assertEqual(summary["results"], [])
        self.assertEqual(summary["components_with_executed_checks"], 0)
        self.assertFalse(summary["current_cycle_executed"])
        self.assertTrue(summary["coverage_complete"])

    def test_completed_component_cycle_starts_a_fresh_revalidation_pass(self):
        components = [{
            "endpoint": f"https://api.example.test/v1/resource-{index}",
            "scope_reference": "scope-a", "class": "authorization",
        } for index in range(2)]
        calls = []

        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory["observations"][0]["url"])
            return {
                "status": "CHECKS_COMPLETED", "checks_run": 1,
                "coverage_complete": True,
                "results": [{
                    "check": "TEST_EXECUTED", "status": "NOT_OBSERVED",
                    "proof_status": "NOT_PROVEN",
                }],
            }

        first = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, max_components=2,
        )
        self.assertTrue(first["cycle_complete"])
        first_count = len(calls)
        second = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, max_components=2,
            start_offset=first["next_offset"],
            cursor_digest=first["inventory_digest"],
            cursor_state=first["cursor_state"],
        )
        self.assertEqual(len(calls), first_count + 2)
        self.assertTrue(second["current_cycle_executed"])
        self.assertEqual(second["components_processed"], 2)
        self.assertEqual(second["components_revalidated"], 2)

    def test_revalidation_covers_every_valid_component_without_arbitrary_cap(self):
        components = [
            {
                "endpoint": f"https://api-{index}.example.test/v1/resource",
                "scope_reference": f"scope-{index}",
                "class": "authorization",
                "severity": "medium",
                "parameter_names": ["id"],
            }
            for index in range(15)
        ]
        calls = []

        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory["observations"][0]["url"])
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}], "coverage_complete": True}

        result = execute_chain_revalidation(
            {"handle": "sample-program"},
            [{"program": "sample-program", "components": components}],
            validator,
            delay=2.0,
        )

        self.assertEqual(result["status"], "COMPONENTS_REVALIDATED")
        self.assertEqual(result["candidate_components"], 15)
        self.assertEqual(result["components_revalidated"], 15)
        self.assertEqual(len(calls), 15)
        self.assertEqual(len(set(calls)), 15)


    def test_planner_keeps_every_component_independent_of_chain_hypothesis_count(self):
        from hunter350.chain_planner import build_chain_validation_queue

        tasks = [{
            "id": f"task-{index}",
            "program": "sample-program",
            "endpoint": f"https://api-{index}.example.test/v1/resource",
            "scope_reference": f"scope-{index}",
            "class": "authorization",
            "severity": "medium",
        } for index in range(260)]
        planned = build_chain_validation_queue(tasks, max_plans=1)
        component_keys = {
            (row["endpoint"], row["scope_reference"])
            for row in planned["component_inventory"]
        }
        expected = {(row["endpoint"], row["scope_reference"]) for row in tasks}
        self.assertEqual(component_keys, expected)
        self.assertFalse(planned["hypothesis_combinations_truncated"])
        self.assertTrue(planned["all_candidates_retained_for_component_revalidation"])

        calls = []
        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory["observations"][0]["url"])
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}], "coverage_complete": True}

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, planned["plans"], validator, delay=0,
            component_inventory=planned["component_inventory"],
        )
        self.assertEqual(result["candidate_components"], 260)
        self.assertEqual(result["components_revalidated"], 260)
        self.assertEqual(len(set(calls)), 260)


    def test_positive_check_counter_without_nested_outcome_is_not_revalidated(self):
        def validator(program, inventory, *, max_checks, delay):
            return {
                "status": "CHECKS_COMPLETED", "checks_run": 1,
                "coverage_complete": True, "results": [],
            }

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [],
            validator,
            component_inventory=[{
                "endpoint": "https://api.example.test/v1/resource",
                "scope_reference": "scope-a", "class": "authorization",
            }],
        )
        self.assertEqual(result["components_revalidated"], 0)
        self.assertEqual(result["components_processed"], 1)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["components_without_executed_checks"], 1)
        self.assertEqual(result["pending_components"][0]["status"], "CHECKS_COMPLETED")

    def test_empty_validator_inventory_is_not_counted_as_revalidated(self):
        def validator(program, inventory, *, max_checks, delay):
            return {
                "status": "NO_ELIGIBLE_ENDPOINTS", "checks_run": 0,
                "coverage_complete": True, "results": [],
            }

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=[{
                "endpoint": "https://api.example.test/v1/resource",
                "scope_reference": "scope-a", "class": "authorization",
            }],
        )
        self.assertEqual(result["components_revalidated"], 0)
        self.assertEqual(result["components_processed"], 1)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["pending_components"][0]["status"], "NO_ELIGIBLE_ENDPOINTS")

    def test_validator_and_nested_statuses_are_reported_separately_from_proof(self):
        def validator(program, inventory, *, max_checks, delay):
            return {
                "status": "CHECKS_COMPLETED", "checks_run": 1,
                "coverage_complete": True,
                "results": [{
                    "check": "OWNED_SYNTHETIC_AUTHORIZATION",
                    "status": "SKIPPED_NO_OWNED_FIXTURE",
                    "proof_status": "NOT_PROVEN",
                }],
            }

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=[{
                "endpoint": "https://api.example.test/v1/resource",
                "scope_reference": "scope-a", "class": "authorization",
            }],
        )
        self.assertEqual(result["validator_status_counts"], {"CHECKS_COMPLETED": 1})
        self.assertEqual(
            result["nested_status_counts"],
            {"OWNED_SYNTHETIC_AUTHORIZATION:SKIPPED_NO_OWNED_FIXTURE": 1},
        )
        self.assertEqual(result["evidence_package_candidates"], 0)
        self.assertEqual(result["components_revalidated"], 0)
        self.assertEqual(result["components_processed"], 1)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["results"][0]["status"], "COMPONENT_REVALIDATION_INCOMPLETE")
        self.assertEqual(result["results"][0]["proof_status"], "NOT_PROVEN")

    def test_invalid_or_cross_program_components_are_not_dispatched(self):
        calls = []

        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory)
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}]}

        plans = [
            {"program": "another-program", "components": [{
                "endpoint": "https://api.example.test/a", "scope_reference": "scope-a",
            }]},
            {"program": "sample-program", "components": [
                {"endpoint": "http://api.example.test/a", "scope_reference": "scope-b"},
                {"endpoint": "https://user:pass@api.example.test/a", "scope_reference": "scope-c"},
                {"endpoint": "https://api.example.test/a", "scope_reference": ""},
            ]},
        ]
        result = execute_chain_revalidation(
            {"handle": "sample-program"}, plans, validator,
        )
        self.assertEqual(result["status"], "NO_CHAIN_COMPONENTS")
        self.assertEqual(result["candidate_components"], 0)
        self.assertEqual(calls, [])

    def test_transient_validator_failure_keeps_the_cycle_retryable(self):
        def validator(program, inventory, *, max_checks, delay):
            return {
                "status": "SCOPE_REFRESH_FAILED", "checks_run": 0,
                "results": [], "coverage_complete": False,
            }

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=[{
                "endpoint": "https://api.example.test/v1/resource",
                "scope_reference": "scope-a", "class": "authorization",
            }],
        )
        self.assertEqual(result["components_processed"], 1)
        self.assertEqual(result["components_revalidated"], 0)
        self.assertEqual(result["next_offset"], 0)
        self.assertFalse(result["cycle_complete"])
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["pending_components"][0]["status"], "SCOPE_REFRESH_FAILED")

    def test_rate_limited_component_keeps_the_component_cursor(self):
        def validator(program, inventory, *, max_checks, delay):
            raise AssertionError("rate-limited component must not be dispatched")

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=[{
                "endpoint": "https://api.example.test/v1/resource",
                "scope_reference": "scope-a", "class": "authorization",
            }],
            rate_limit_checker=lambda endpoint, scope_ref: True,
        )
        self.assertEqual(result["components_processed"], 1)
        self.assertEqual(result["next_offset"], 0)
        self.assertFalse(result["cycle_complete"])
        self.assertEqual(result["pending_components"][0]["status"], "DEFERRED_ASSET_RATE_LIMIT")

    def test_incomplete_validator_result_is_not_counted_as_revalidated(self):
        def validator(program, inventory, *, max_checks, delay):
            return {
                "status": "PARTIAL_DEFERRED",
                "checks_run": 0,
                "results": [],
                "coverage_complete": False,
                "deferred_endpoints": 1,
            }

        plans = [{
            "program": "sample-program",
            "components": [{
                "endpoint": "https://api.example.test/v1/resource",
                "scope_reference": "scope-a",
                "class": "authorization",
                "severity": "medium",
            }],
        }]
        result = execute_chain_revalidation(
            {"handle": "sample-program"}, plans, validator, delay=0,
        )
        self.assertEqual(result["components_revalidated"], 0)
        self.assertEqual(result["candidate_components"], 1)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["status"], "COMPONENTS_REVALIDATION_PENDING")
        self.assertEqual(len(result["pending_components"]), 1)
        self.assertEqual(result["results"][0]["status"], "COMPONENT_REVALIDATION_INCOMPLETE")

    def test_chain_hypothesis_frontier_resumes_without_losing_combinations(self):
        from hunter350.chain_planner import build_chain_validation_queue

        classes = ["authorization", "idor", "privilege_escalation", "information_disclosure"]
        tasks = [{
            "id": f"task-{index}", "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/resource-{index}",
            "scope_reference": "scope-a", "class": kind,
            "severity": "medium",
        } for index, kind in enumerate(classes)]
        first = build_chain_validation_queue(tasks, max_plans=2)
        self.assertEqual(first["hypotheses_processed"], 2)
        self.assertTrue(first["hypothesis_combinations_truncated"])
        second = build_chain_validation_queue(
            tasks, max_plans=2, start_offset=first["next_hypothesis_offset"],
            cursor_digest=first["candidate_digest"],
        )
        self.assertEqual(second["hypothesis_offset"], 2)
        self.assertEqual(second["hypotheses_processed"], 2)
        self.assertNotEqual(first["plans"][0]["id"], second["plans"][0]["id"])
        self.assertEqual(first["candidate_digest"], second["candidate_digest"])


    def test_chain_hypothesis_frontier_persists_without_replaying_prior_paths(self):
        from hunter350.chain_planner import build_chain_validation_queue

        classes = ["authorization", "idor", "privilege_escalation",
                   "information_disclosure", "csrf", "cors"]
        tasks = [{
            "id": f"task-{index}", "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/resource-{index}",
            "scope_reference": "scope-a", "class": kind,
            "severity": "medium",
        } for index, kind in enumerate(classes)]

        first = build_chain_validation_queue(tasks, max_plans=2)
        self.assertEqual(first["hypotheses_processed"], 2)
        self.assertIsNone(first["total_hypotheses"])
        self.assertTrue(first["next_cursor_state"]["stack"])

        second = build_chain_validation_queue(
            tasks, max_plans=2,
            start_offset=first["next_hypothesis_offset"],
            cursor_digest=first["candidate_digest"],
            cursor_state=first["next_cursor_state"],
        )
        self.assertEqual(second["hypothesis_offset"], first["next_hypothesis_offset"])
        self.assertEqual(second["candidate_digest"], first["candidate_digest"])
        self.assertNotEqual(first["plans"][0]["component_task_ids"],
                            second["plans"][0]["component_task_ids"])

        seen = {
            tuple(row["component_task_ids"])
            for row in first["plans"] + second["plans"]
        }
        cursor = second
        for _ in range(100):
            if cursor["hypothesis_cycle_complete"]:
                break
            cursor = build_chain_validation_queue(
                tasks, max_plans=2,
                start_offset=cursor["next_hypothesis_offset"],
                cursor_digest=cursor["candidate_digest"],
                cursor_state=cursor["next_cursor_state"],
            )
            page_keys = {tuple(row["component_task_ids"]) for row in cursor["plans"]}
            self.assertFalse(seen.intersection(page_keys))
            seen.update(page_keys)
        self.assertTrue(cursor["hypothesis_cycle_complete"])

    def test_out_of_scope_dependency_is_context_only_never_component(self):
        from hunter350.chain_planner import build_chain_validation_queue

        tasks = [{
            "id": "task-1", "program": "sample-program",
            "endpoint": "https://app.example.test/api/users",
            "scope_reference": "scope-app", "class": "authorization",
        }, {
            "id": "task-2", "program": "sample-program",
            "endpoint": "https://app.example.test/api/profile",
            "scope_reference": "scope-app", "class": "idor",
        }]
        context = [{
            "program": "sample-program", "host": "identity.vendor.test",
            "source_scope_reference": "scope-app", "scope_status": "OUT_OF_SCOPE",
            "context_only": True, "interaction_allowed": False,
        }]
        result = build_chain_validation_queue(tasks, context_nodes=context)
        chain = next(row for row in result["plans"] if len(row["components"]) == 2)
        self.assertEqual(len(chain["contextual_dependencies"]), 1)
        node = chain["contextual_dependencies"][0]
        self.assertEqual(node["scope_status"], "OUT_OF_SCOPE")
        self.assertTrue(node["context_only"])
        self.assertFalse(node["interaction_allowed"])
        self.assertNotIn("endpoint", node)

    def test_same_endpoint_keeps_distinct_vulnerability_class_components(self):
        components = [
            {"endpoint": "https://api.example.test/v1/resource",
             "scope_reference": "scope-a", "class": "idor", "severity": "high"},
            {"endpoint": "https://api.example.test/v1/resource",
             "scope_reference": "scope-a", "class": "authorization", "severity": "medium"},
        ]
        calls = []
        def validator(program, inventory, *, max_checks, delay):
            endpoint = inventory["observations"][0]["surface_manifest"]["endpoints"][0]
            calls.append(endpoint["class_hints"])
            return {"status": "CHECKS_COMPLETED", "checks_run": 1,
                    "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}], "coverage_complete": True}
        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, delay=0,
        )
        self.assertEqual(result["candidate_components"], 2)
        self.assertEqual(result["components_revalidated"], 2)
        self.assertEqual(len(calls), 2)
        self.assertEqual({row[0] for row in calls}, {"idor", "authorization"})

    def test_changed_component_inventory_resets_stale_offset(self):
        components = [
            {"endpoint": f"https://api-{i}.example.test/v1/resource",
             "scope_reference": f"scope-{i}", "class": "authorization"}
            for i in range(3)
        ]
        calls = []
        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory["observations"][0]["url"])
            return {"status": "CHECKS_COMPLETED", "checks_run": 1,
                    "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}], "coverage_complete": True}
        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, start_offset=2,
            cursor_digest="stale-inventory-digest", max_components=1,
        )
        self.assertEqual(calls, ["https://api-0.example.test/v1/resource"])
        self.assertEqual(result["start_offset"], 0)
        self.assertFalse(result["cycle_complete"])

    def test_out_of_scope_dependency_adds_high_impact_context_but_never_active_component(self):
        from hunter350.chain_planner import build_chain_validation_queue
        tasks = [
            {"id": "a", "program": "sample-program",
             "endpoint": "https://app.example.test/api/auth",
             "scope_reference": "scope-app", "class": "authentication"},
            {"id": "b", "program": "sample-program",
             "endpoint": "https://app.example.test/api/profile",
             "scope_reference": "scope-app", "class": "authorization"},
        ]
        context = [{
            "program": "sample-program", "host": "identity.vendor.test",
            "source_scope_reference": "scope-app", "scope_status": "OUT_OF_SCOPE",
            "context_only": True, "interaction_allowed": False,
        }]
        result = build_chain_validation_queue(tasks, context_nodes=context)
        chain = next(row for row in result["plans"] if len(row["components"]) == 2)
        hypothesis = chain["contextual_chain_hypothesis"]
        self.assertEqual(hypothesis["impact_threshold"], "HIGH_OR_CRITICAL_COMBINED_IMPACT")
        self.assertFalse(hypothesis["active_dependency_requests_allowed"])
        self.assertFalse(hypothesis["dependency_is_active_component"])
        self.assertEqual(len(hypothesis["passive_dependencies"]), 1)
        self.assertTrue(all("endpoint" not in row for row in hypothesis["passive_dependencies"]))

    def test_chain_graph_can_generate_more_than_four_semantic_steps(self):
        from hunter350.chain_planner import build_chain_validation_queue

        classes = [
            "open_redirect", "oauth", "authentication",
            "authorization", "idor", "privilege_escalation",
        ]
        tasks = [{
            "id": f"step-{index}", "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/step-{index}",
            "scope_reference": "scope-a", "class": kind,
            "severity": "medium",
        } for index, kind in enumerate(classes)]
        result = build_chain_validation_queue(tasks, max_plans=250)
        self.assertTrue(any(len(plan["components"]) >= 6 for plan in result["plans"]))

    def test_paginated_clean_components_accumulate_coverage_across_pages(self):
        components = [{
            "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/clean-{index}",
            "scope_reference": "scope-a", "class": "authorization", "severity": "medium",
        } for index in range(3)]

        def validator(program, inventory, *, max_checks, delay):
            return {"status": "COMPLETE", "checks_run": 1,
                    "coverage_complete": True, "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}]}

        first = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, max_components=2,
        )
        self.assertFalse(first["coverage_complete"])
        second = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, start_offset=first["next_offset"],
            cursor_digest=first["inventory_digest"], cursor_state=first["cursor_state"],
            max_components=2,
        )
        self.assertTrue(second["cycle_complete"])
        self.assertTrue(second["coverage_complete"])
        self.assertEqual(second["components_revalidated"], 3)

    def test_incomplete_prior_component_page_prevents_false_complete_final_page(self):
        components = [{
            "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/item-{index}",
            "scope_reference": "scope-a", "class": "authorization", "severity": "medium",
        } for index in range(2)]

        def incomplete_first(program, inventory, *, max_checks, delay):
            return {"status": "PARTIAL", "checks_run": 0,
                    "coverage_complete": False, "results": []}

        first = execute_chain_revalidation(
            {"handle": "sample-program"}, [], incomplete_first,
            component_inventory=components, max_components=1,
        )
        self.assertFalse(first["cursor_state"]["pages_clean"])

        def complete(program, inventory, *, max_checks, delay):
            return {"status": "COMPLETE", "checks_run": 1,
                    "coverage_complete": True, "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}]}

        second = execute_chain_revalidation(
            {"handle": "sample-program"}, [], complete,
            component_inventory=components, start_offset=first["next_offset"],
            cursor_digest=first["inventory_digest"], cursor_state=first["cursor_state"],
            max_components=1,
        )
        self.assertTrue(second["cycle_complete"])
        self.assertFalse(second["coverage_complete"])

    def test_terminal_unsupported_component_advances_without_claiming_coverage(self):
        components = [{
            "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/resource-{index}",
            "scope_reference": "scope-a",
            "class": "authorization",
            "severity": "medium",
        } for index in range(2)]

        def validator(program, inventory, *, max_checks, delay):
            return {
                "status": "NO_SAFE_METHOD_ENDPOINTS",
                "checks_run": 0, "coverage_complete": False,
                "cycle_complete": True, "deferred_endpoints": 1,
                "results": [],
            }

        first = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, start_offset=0, max_components=1,
        )
        self.assertEqual(first["components_processed"], 1)
        self.assertFalse(first["coverage_complete"])
        self.assertFalse(first["cycle_complete"])
        second = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, start_offset=first["next_offset"],
            max_components=1,
        )
        self.assertTrue(second["cycle_complete"])
        self.assertFalse(second["coverage_complete"])
        self.assertEqual(second["components_revalidated"], 0)


    def test_deferred_first_component_does_not_deadlock_remaining_components(self):
        """A perpetually deferred component must not block the rest of the queue."""
        components = [{
            "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/resource-{index}",
            "scope_reference": "scope-a",
            "class": "authorization",
            "severity": "medium",
        } for index in range(3)]
        seen = []

        def validator(program, inventory, *, max_checks, delay):
            url = inventory["observations"][0]["url"]
            seen.append(url)
            if url.endswith("resource-0"):
                return {"status": "PARTIAL_DEFERRED", "checks_run": 0, "results": [],
                        "coverage_complete": False, "deferred_endpoints": 1}
            return {"status": "CHECKS_COMPLETED", "checks_run": 1,
                    "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}],
                    "coverage_complete": True}

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, start_offset=0,
        )
        self.assertEqual(len(seen), 3, "every component must be attempted despite the deferral")
        self.assertEqual(result["components_revalidated"], 2)
        self.assertEqual(result["components_processed"], 3)
        self.assertEqual(len(result["results"]), 3)
        self.assertEqual(len(result["pending_components"]), 1)
        self.assertFalse(result["cycle_complete"], "retryable pending work keeps the cycle open")
        self.assertEqual(result["status"], "COMPONENTS_PARTIALLY_REVALIDATED")

    def test_rate_limited_component_stops_the_pass_without_advancing_past_it(self):
        components = [{
            "program": "sample-program",
            "endpoint": f"https://api.example.test/v1/resource-{index}",
            "scope_reference": "scope-a",
            "class": "authorization",
            "severity": "medium",
        } for index in range(3)]

        def validator(program, inventory, *, max_checks, delay):
            return {"status": "RATE_LIMITED_STOP", "checks_run": 0, "results": [],
                    "coverage_complete": False, "rate_limited": True,
                    "retry_after_seconds": 90}

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, [], validator,
            component_inventory=components, start_offset=0,
        )
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after_seconds"], 90)
        self.assertEqual(result["components_processed"], 0)
        self.assertEqual(result["next_offset"], 0, "resume exactly at the limited component")


    def test_component_revalidation_cursor_resumes_without_restarting_page_zero(self):
        components = [{
            "endpoint": f"https://api-{index}.example.test/v1/resource",
            "scope_reference": f"scope-{index}",
            "class": "authorization",
            "severity": "medium",
        } for index in range(7)]
        visited = []
        cursor_digest = ""
        cursor_state = None
        offset = 0
        result = None

        def validator(program, inventory, *, max_checks, delay):
            url = inventory["observations"][0]["url"]
            visited.append(url)
            return {
                "status": "CHECKS_COMPLETED", "checks_run": 1,
                "results": [{"check": "TEST_EXECUTED", "status": "NOT_OBSERVED", "proof_status": "NOT_PROVEN"}], "coverage_complete": True,
            }

        for _ in range(5):
            result = execute_chain_revalidation(
                {"handle": "sample-program"}, [], validator,
                component_inventory=components, delay=0,
                start_offset=offset, cursor_digest=cursor_digest,
                cursor_state=cursor_state, max_components=2,
            )
            offset = result["next_offset"]
            cursor_digest = result["inventory_digest"]
            cursor_state = result["cursor_state"]
            if result["cycle_complete"]:
                break

        expected = {row["endpoint"] for row in components}
        self.assertEqual(set(visited), expected)
        self.assertEqual(len(visited), len(expected))
        self.assertTrue(result["cycle_complete"])
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["components_revalidated"], 7)


if __name__ == "__main__":
    unittest.main()
