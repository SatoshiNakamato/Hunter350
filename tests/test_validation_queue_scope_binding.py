"""Validation queue must never confuse identical URLs from different scopes."""
import unittest
from unittest.mock import patch

from hunter350.validation_engine import build_validation_queue


class ValidationQueueScopeBindingTests(unittest.TestCase):
    def setUp(self):
        self.program = {"handle": "sample-program", "policy": "allowed"}
        url = "https://example.com/api/users"
        self.scan = {"observations": [
            {"scope_reference": "scope-a", "surface_manifest": {
                "endpoints": [{"url": url, "source": "openapi", "class_hints": []}]}},
            {"scope_reference": "scope-b", "surface_manifest": {
                "endpoints": [{"url": url, "source": "browser", "class_hints": []}]}},
        ]}

    def test_exact_scope_recommendations_are_preserved_separately(self):
        recommendations = [
            {"endpoint": "https://example.com/api/users", "scope_reference": "scope-a",
             "class": "idor", "priority": "P1"},
            {"endpoint": "https://example.com/api/users", "scope_reference": "scope-b",
             "class": "idor", "priority": "P1"},
        ]
        with patch("hunter350.validation_engine.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"):
            result = build_validation_queue(
                self.program, self.scan, {"recommendations": recommendations},
            )
        self.assertEqual(len(result["tasks"]), 2)
        self.assertEqual({row["scope_reference"] for row in result["tasks"]},
                         {"scope-a", "scope-b"})
        for task in result["tasks"]:
            self.assertEqual(task["status"], "QUEUED_NOT_EXECUTED")
            self.assertEqual(task["adapter_mapping_status"], "MAPPED_FOR_RESEARCH_ROUTING")
            self.assertEqual(task["proof_status"], "NOT_PROVEN")

    def test_same_scope_endpoint_merges_class_hints_and_methods(self):
        from hunter350.validation_engine import _known_endpoints
        url = "https://example.com/api/users"
        scan = {"observations": [
            {"scope_reference": "scope-a", "surface_manifest": {"endpoints": [
                {"url": url, "source": "html", "class_hints": ["idor"],
                 "declared_methods": ["GET"], "query_parameter_names": ["id"]},
            ]}},
            {"scope_reference": "scope-a", "surface_manifest": {"endpoints": [
                {"url": url, "source": "openapi", "class_hints": ["authorization"],
                 "declared_methods": ["POST"], "query_parameter_names": ["user_id"]},
            ]}},
        ]}
        row = _known_endpoints(scan)[(url, "scope-a")]
        self.assertEqual(set(row["class_hints"]), {"idor", "authorization"})
        self.assertEqual(set(row["declared_methods"]), {"GET", "POST"})
        self.assertEqual(set(row["query_parameter_names"]), {"id", "user_id"})
        self.assertEqual(row["source"], "merged_inventory")

    def test_missing_scope_reference_is_rejected_when_url_is_ambiguous(self):
        with patch("hunter350.validation_engine.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"):
            result = build_validation_queue(
                self.program, self.scan,
                {"recommendations": [{
                    "endpoint": "https://example.com/api/users",
                    "class": "idor", "priority": "P1",
                }]},
            )
        self.assertEqual(result["tasks"], [])


    def test_submission_eligible_vdp_asset_is_not_blocked_without_bounty(self):
        from hunter350.validation_engine import validate_task_binding
        program = {
            "handle": "sample-program",
            "policy": "automated testing allowed",
            "research_eligible": True,
        }
        task = {
            "program": "sample-program",
            "endpoint": "https://example.com/api/users",
            "scope_reference": "scope-vdp",
        }
        raw_scopes = [{
            "id": "scope-vdp",
            "attributes": {
                "asset_type": "URL",
                "asset_identifier": "https://example.com/api",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "",
                "reference": "scope-vdp",
            },
        }]
        self.assertTrue(validate_task_binding(task, program, raw_scopes))
if __name__ == "__main__":
    unittest.main()
