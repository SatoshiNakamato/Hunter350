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
