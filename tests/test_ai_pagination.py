"""Regression tests for complete AI triage and scope-bound recommendations."""
import json
import unittest
from unittest.mock import patch

from hunter350.ai_analysis import analyze_surface, _clean_recommendations


class AIPaginationTests(unittest.TestCase):
    def setUp(self):
        self.scan = {
            "observations": [{
                "scope_reference": "scope-a",
                "url": "https://example.com/",
                "surface_manifest": {
                    "endpoints": [
                        {"url": f"https://example.com/api/resource-{i}",
                         "source": "openapi", "query_parameter_names": [],
                         "class_hints": []}
                        for i in range(31)
                    ],
                },
            }],
        }

    def test_ai_triage_resumes_after_thirty_endpoint_provider_page(self):
        def provider(_name, _prompt, _key, _model):
            return json.dumps({"recommendations": []}), 1, {}

        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("gemini", "not-a-real-key", "model")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            first = analyze_surface(self.scan)
            second = analyze_surface(
                self.scan, start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
        self.assertEqual(first["endpoint_count"], 30)
        self.assertFalse(first["coverage_complete"])
        self.assertEqual(first["next_offset"], 30)
        self.assertEqual(second["endpoint_count"], 1)
        self.assertTrue(second["coverage_complete"])
        self.assertEqual(second["candidate_endpoints"], 31)

    def test_changed_ai_inventory_resets_stale_cursor(self):
        def provider(_name, _prompt, _key, _model):
            return json.dumps({"recommendations": []}), 1, {}

        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("gemini", "not-a-real-key", "model")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            result = analyze_surface(self.scan, start_offset=30, cursor_digest="stale")
        self.assertEqual(result["start_offset"], 0)

    def test_endpoint_rows_merge_hints_for_same_url_and_scope(self):
        from hunter350.ai_analysis import _endpoint_rows
        scan = {"observations": [
            {"scope_reference": "scope-a", "surface_manifest": {"endpoints": [
                {"url": "https://example.com/api/users", "source": "html",
                 "class_hints": ["idor"], "declared_methods": ["GET"]},
            ]}},
            {"scope_reference": "scope-a", "surface_manifest": {"endpoints": [
                {"url": "https://example.com/api/users", "source": "openapi",
                 "class_hints": ["authorization"], "declared_methods": ["POST"]},
            ]}},
        ]}
        rows = _endpoint_rows(scan)
        self.assertEqual(len(rows), 1)
        self.assertEqual(set(rows[0]["class_hints"]), {"idor", "authorization"})
        self.assertEqual(set(rows[0]["declared_methods"]), {"GET", "POST"})
        self.assertEqual(rows[0]["source"], "merged_inventory")

    def test_recommendation_must_match_exact_scope_binding(self):
        endpoints = [
            {"url": "https://example.com/api/users", "scope_reference": "scope-a"},
            {"url": "https://example.com/api/users", "scope_reference": "scope-b"},
        ]
        ambiguous = _clean_recommendations({"recommendations": [{
            "endpoint": "https://example.com/api/users",
            "class": "idor", "priority": "P1",
        }]}, endpoints)
        exact = _clean_recommendations({"recommendations": [{
            "endpoint": "https://example.com/api/users", "scope_reference": "scope-b",
            "class": "idor", "priority": "P1",
        }]}, endpoints)
        self.assertEqual(ambiguous, [])
        self.assertEqual(len(exact), 1)
        self.assertEqual(exact[0]["scope_reference"], "scope-b")


if __name__ == "__main__":
    unittest.main()
