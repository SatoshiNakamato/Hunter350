"""Regression tests for bounded chain component revalidation."""
import unittest

from hunter350.chain_executor import execute_chain_revalidation


class ChainExecutorTests(unittest.TestCase):
    def test_revalidation_covers_up_to_twelve_valid_components(self):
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
            return {"status": "CHECKS_COMPLETED", "checks_run": 1, "results": []}

        result = execute_chain_revalidation(
            {"handle": "sample-program"},
            [{"program": "sample-program", "components": components}],
            validator,
            max_endpoints=99,
            delay=2.0,
        )

        self.assertEqual(result["status"], "COMPONENTS_REVALIDATED")
        self.assertEqual(result["candidate_components"], 15)
        self.assertEqual(result["components_revalidated"], 12)
        self.assertEqual(len(calls), 12)
        self.assertEqual(len(set(calls)), 12)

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
            {"handle": "sample-program"}, plans, validator, max_endpoints=12,
        )
        self.assertEqual(result["status"], "NO_CHAIN_COMPONENTS")
        self.assertEqual(result["candidate_components"], 0)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
