"""Chain planner bounds prevent pathological path growth and oversized pages."""
import unittest
from unittest.mock import patch

from hunter350.chain_planner import build_chain_validation_queue


def _task(index):
    return {
        "id": str(index),
        "program": "wickr",
        "scope_reference": "scope-1",
        "endpoint": f"https://app.example/api/{index}",
        "class": "ssrf",
        "severity": "low",
        "declared_methods": ["GET"],
    }


class ChainPlannerBoundsTests(unittest.TestCase):
    def test_simple_path_depth_is_capped_even_for_cyclic_compatibility(self):
        tasks = [_task(index) for index in range(20)]
        with patch.dict(
            "hunter350.chain_planner.CHAIN_CLASS_COMPATIBILITY",
            {"ssrf": {"ssrf"}},
        ):
            result = build_chain_validation_queue(tasks, max_plans=1000)
        self.assertTrue(result["plans"])
        self.assertLessEqual(
            max(len(plan["components"]) for plan in result["plans"]), 5
        )
        self.assertLessEqual(len(result["plans"]), 100)

    def test_candidate_input_is_bounded(self):
        with self.assertRaises(ValueError):
            build_chain_validation_queue([_task(index) for index in range(5001)])


if __name__ == "__main__":
    unittest.main()


class ChainExecutorPaginationTests(unittest.TestCase):
    def test_multi_page_component_completion_is_accumulated(self):
        from hunter350.chain_executor import execute_chain_revalidation

        components = [{
            "endpoint": f"https://app.example/api/{index}",
            "scope_reference": f"scope-{index}",
            "class": "authorization",
            "program": "wickr",
            "declared_methods": ["GET"],
        } for index in range(5)]

        def validator(_program, _inventory, *, max_checks, delay):
            return {
                "status": "VALIDATION_COMPLETE",
                "checks_run": 1,
                "coverage_complete": True,
                "results": [],
            }

        first = execute_chain_revalidation(
            {"handle": "wickr"}, [], validator,
            component_inventory=components, max_components=2,
        )
        self.assertFalse(first["cycle_complete"])
        self.assertEqual(first["components_revalidated"], 2)
        second = execute_chain_revalidation(
            {"handle": "wickr"}, [], validator,
            component_inventory=components, max_components=2,
            start_offset=first["next_offset"], cursor_state=first["cursor_state"],
        )
        self.assertFalse(second["cycle_complete"])
        self.assertEqual(second["components_revalidated"], 4)
        third = execute_chain_revalidation(
            {"handle": "wickr"}, [], validator,
            component_inventory=components, max_components=2,
            start_offset=second["next_offset"], cursor_state=second["cursor_state"],
        )
        self.assertTrue(third["cycle_complete"])
        self.assertTrue(third["coverage_complete"])
        self.assertEqual(third["components_revalidated"], 5)

    def test_retryable_component_keeps_cursor_on_that_component(self):
        from hunter350.chain_executor import execute_chain_revalidation

        components = [{
            "endpoint": f"https://app.example/api/{index}",
            "scope_reference": f"scope-{index}",
            "class": "authorization",
            "program": "wickr",
        } for index in range(3)]

        result = execute_chain_revalidation(
            {"handle": "wickr"}, [],
            lambda *_args, **_kwargs: {
                "status": "PARTIAL_DEFERRED", "checks_run": 0,
                "coverage_complete": False,
                "results": [{"status": "RATE_LIMITED_STOP"}],
                "rate_limited": True,
            },
            component_inventory=components, max_components=2,
        )
        self.assertFalse(result["cycle_complete"])
        self.assertEqual(result["next_offset"], 0)
        self.assertTrue(result["retryable_pending"])


if __name__ == "__main__":
    unittest.main()
