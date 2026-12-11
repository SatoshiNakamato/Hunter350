import unittest
from hunter350.validation_engine import build_validation_queue, validate_task_binding


class ValidationEngineTests(unittest.TestCase):
    def setUp(self):
        self.program = {"handle": "demo", "url": "https://hackerone.com/demo",
                        "policy": "Automated security testing is permitted within scope."}
        self.scan = {"observations": [{"scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{"url": "https://app.example.test/api/users", "source": "javascript"}]}}]}
        self.ai = {"recommendations": [{"endpoint": "https://app.example.test/api/users",
            "class": "authorization", "priority": "P1", "confidence": "medium",
            "rationale": "Object route may need authorization review.",
            "root_cause_hypothesis": "Possible missing ownership check.",
            "impact_hypothesis": "Cross-account access to a synthetic object may be possible.",
            "validation_steps": ["Use two researcher-owned accounts."],
            "evidence_needed": ["Compare owner and non-owner response."],
            "remediation": "Enforce object-level authorization server-side.",
            "patch_example": "Patch requires source framework context.",
            "regression_tests": ["Non-owner request is denied."]}]}

    def test_builds_automatic_adapter_dispatch_and_carries_remediation(self):
        queue = build_validation_queue(self.program, self.scan, self.ai)
        self.assertEqual(queue["status"], "READY")
        self.assertEqual(len(queue["tasks"]), 1)
        task = queue["tasks"][0]
        self.assertEqual(task["status"], "AUTOMATED_ADAPTER_AVAILABLE")
        self.assertEqual(task["adapter"], "owned_synthetic_authorization")
        self.assertEqual(task["evidence_status"], "NO_PROOF")
        self.assertEqual(task["proof_status"], "NOT_PROVEN")
        self.assertIn("two distinct researcher-owned accounts", task["safe_test_requirements"])
        self.assertIn("authorization", task["remediation"])
        self.assertTrue(task["validation_steps"])
        self.assertTrue(task["evidence_needed"])
        self.assertTrue(task["regression_tests"])

    def test_additional_classes_route_to_real_bounded_adapters(self):
        classes = {
            "open_redirect": "open_redirect_canary",
            "cors": "cors_preflight",
            "graphql": "graphql_read_only",
            "template_injection": "template_expression_canary",
        }
        recommendations = [
            dict(self.ai["recommendations"][0], **{"class": kind})
            for kind in classes
        ]
        queue = build_validation_queue(self.program, self.scan, {"recommendations": recommendations})
        routes = {task["class"]: task["adapter"] for task in queue["tasks"]}
        self.assertEqual(routes, classes)
        self.assertTrue(all(task["proof_status"] == "NOT_PROVEN" for task in queue["tasks"]))

    def test_class_hints_autonomously_queue_fixture_work_without_ai(self):
        scan = {"observations": [{"scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [{
                "url": "https://app.example.test/api/search", "source": "browser",
                "class_hints": ["sql_injection", "business_logic", "request_smuggling"],
            }]}}]}
        queue = build_validation_queue(self.program, scan, {"recommendations": []})
        tasks = {task["class"]: task for task in queue["tasks"]}
        self.assertEqual(set(tasks), {"sql_injection", "business_logic", "request_smuggling"})
        self.assertTrue(all(task["status"] == "OWNED_SANDBOX_FIXTURE_REQUIRED" for task in tasks.values()))
        self.assertTrue(all(task["proof_status"] == "NOT_PROVEN" for task in tasks.values()))

    def test_ai_cannot_invent_endpoint_or_class(self):
        ai = {"recommendations": [
            dict(self.ai["recommendations"][0], endpoint="https://outside.test/api"),
            dict(self.ai["recommendations"][0], **{"class": "arbitrary_payload"}),
        ]}
        self.assertEqual(build_validation_queue(self.program, self.scan, ai)["tasks"], [])

    def test_policy_unclear_blocks_queue(self):
        program = dict(self.program, policy="Testing within scope is permitted.")
        result = build_validation_queue(program, self.scan, self.ai)
        self.assertEqual(result["status"], "BLOCKED_POLICY")
        self.assertEqual(result["tasks"], [])

    def test_scanner_only_permission_does_not_authorize_active_validation(self):
        program = dict(self.program, policy="Scanners must be configured to not send more than 5 requests per second.")
        result = build_validation_queue(program, self.scan, self.ai)
        self.assertEqual(result["status"], "BLOCKED_POLICY")
        self.assertEqual(result["tasks"], [])

    def test_current_structured_scope_is_rechecked(self):
        task = build_validation_queue(self.program, self.scan, self.ai)["tasks"][0]
        scopes = [{"id": "asset-1", "attributes": {"asset_type": "DOMAIN",
            "asset_identifier": "app.example.test", "eligible_for_submission": True,
            "eligible_for_bounty": True, "reference": "asset-1"}}]
        self.assertTrue(validate_task_binding(task, self.program, scopes))
        self.assertFalse(validate_task_binding(task, dict(self.program, policy="No automated testing."), scopes))
        self.assertFalse(validate_task_binding(dict(task, scope_reference="wrong"), self.program, scopes))


if __name__ == "__main__":
    unittest.main()
