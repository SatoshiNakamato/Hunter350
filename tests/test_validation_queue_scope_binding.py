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


if __name__ == "__main__":
    unittest.main()
