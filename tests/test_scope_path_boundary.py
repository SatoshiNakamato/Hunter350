"""Regression tests for URL scope boundaries and wildcard coverage reporting."""
import unittest
from unittest.mock import patch

from hunter350 import engine
from hunter350.scope import ScopedAsset, url_is_in_scope


class ScopePathBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="high",
            scope_reference="scope-url-app",
            program_handle="sample-program",
        )

    def test_allows_exact_and_nested_paths(self):
        self.assertTrue(url_is_in_scope("https://example.com/app", self.asset))
        self.assertTrue(url_is_in_scope("https://example.com/app/users?id=1", self.asset))

    def test_rejects_prefix_confusion_and_other_hosts(self):
        self.assertFalse(url_is_in_scope("https://example.com/application", self.asset))
        self.assertFalse(url_is_in_scope("https://sub.example.com/app", self.asset))

    def test_rejects_literal_and_encoded_dot_segment_traversal(self):
        candidates = (
            "https://example.com/app/../admin",
            "https://example.com/app/%2e%2e/admin",
            "https://example.com/app/%252e%252e/admin",
            "https://example.com/app/%252525252e%252525252e/admin",
            "https://example.com/app/%2f..%2fadmin",
            "https://example.com/app/%5c..%5cadmin",
        )
        for candidate in candidates:
            with self.subTest(candidate=candidate):
                self.assertFalse(url_is_in_scope(candidate, self.asset))

    def test_wildcard_scope_is_not_silently_reported_as_complete(self):
        raw_scope = {
            "id": "wildcard-1",
            "attributes": {
                "asset_type": "WILDCARD",
                "asset_identifier": "*.example.com",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "",
                "max_severity": "high",
                "reference": "wildcard-scope-ref",
            },
        }
        with patch.object(engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(engine, "fetch_structured_scopes", return_value=[raw_scope]), \
             patch.object(engine, "_automation_prohibited", return_value=False):
            result = engine.scan_program({
                "handle": "sample-program",
                "policy": "automated testing is permitted",
                "research_eligible": True,
            })

        coverage = result["scope_coverage"]
        self.assertTrue(coverage["cycle_complete"])
        self.assertFalse(coverage["coverage_complete"])
        self.assertEqual(len(coverage["unresolved_wildcard_assets"]), 1)
        self.assertEqual(coverage["unresolved_wildcard_assets"][0]["active_requests_made"], 0)
        self.assertEqual(result["scanned"], [])


if __name__ == "__main__":
    unittest.main()
