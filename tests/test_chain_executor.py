"""Regression tests for complete in-scope chain component revalidation."""
import unittest

from hunter350.chain_executor import execute_chain_revalidation


class ChainExecutorTests(unittest.TestCase):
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
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "results": [], "coverage_complete": True}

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


    def test_planner_keeps_every_component_even_when_hypothesis_budget_is_exhausted(self):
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
            for plan in planned["plans"]
            for row in plan.get("components", [])
        }
        expected = {(row["endpoint"], row["scope_reference"]) for row in tasks}
        self.assertEqual(component_keys, expected)
        self.assertTrue(planned["hypothesis_combinations_truncated"])
        self.assertTrue(planned["all_candidates_retained_for_component_revalidation"])

        calls = []
        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory["observations"][0]["url"])
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "results": [], "coverage_complete": True}

        result = execute_chain_revalidation(
            {"handle": "sample-program"}, planned["plans"], validator, delay=0,
        )
        self.assertEqual(result["candidate_components"], 260)
        self.assertEqual(result["components_revalidated"], 260)
        self.assertEqual(len(set(calls)), 260)


    def test_invalid_or_cross_program_components_are_not_dispatched(self):
        calls = []

        def validator(program, inventory, *, max_checks, delay):
            calls.append(inventory)
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "results": []}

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


if __name__ == "__main__":
    unittest.main()
