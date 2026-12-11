import unittest

from hunter350.chain_planner import build_chain_validation_queue


def task(identifier, kind, severity="medium", **extra):
    item = {
        "id": identifier, "program": "demo", "scope_reference": "asset-1",
        "endpoint": "https://app.example.test/api/" + identifier,
        "class": kind, "severity": severity,
    }
    item.update(extra)
    return item


class ChainPlannerTests(unittest.TestCase):
    def test_plans_medium_plus_high_and_high_plus_critical(self):
        result = build_chain_validation_queue([
            task("a", "authorization", "medium"),
            task("b", "authentication", "high"),
            task("c", "business_logic", "critical"),
        ])
        self.assertEqual(result["status"], "READY")
        severities = [tuple(plan["component_severities"]) for plan in result["plans"]]
        self.assertIn(("medium", "high"), severities)
        self.assertIn(("high", "critical"), severities)
        self.assertTrue(all(plan["proof_status"] == "NOT_PROVEN" for plan in result["plans"]))

    def test_cooccurrence_never_becomes_a_proven_chain(self):
        result = build_chain_validation_queue([
            task("a", "authorization"), task("b", "authentication", "high")
        ])
        self.assertEqual(result["plans"][0]["status"], "MANUAL_CONTROLLED_CHAIN_TEST_REQUIRED")
        self.assertEqual(result["plans"][0]["severity_assessment"], "UNRATED_PENDING_COMBINED_IMPACT_EVIDENCE")

    def test_cross_program_or_cross_origin_tasks_do_not_combine(self):
        result = build_chain_validation_queue([
            task("a", "authorization"),
            task("b", "authentication", "high", program="other"),
            task("c", "business_logic", "high", endpoint="https://other.example.test/api/c"),
        ])
        self.assertEqual(result["plans"], [])

    def test_requires_distinct_classes_and_explicit_severity(self):
        result = build_chain_validation_queue([
            task("a", "authorization"),
            task("b", "authorization", "high"),
            task("c", "authentication", "unknown"),
        ])
        self.assertEqual(result["plans"], [])

    def test_invalid_http_endpoint_is_rejected(self):
        result = build_chain_validation_queue([
            task("a", "authorization", endpoint="http://app.example.test/a"),
            task("b", "authentication", "high"),
        ])
        self.assertEqual(result["plans"], [])


if __name__ == "__main__":
    unittest.main()
