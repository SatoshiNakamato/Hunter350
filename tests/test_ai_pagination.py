"""Regression tests for complete AI triage and scope-bound recommendations."""
import json
import unittest
from unittest.mock import patch

from hunter350.ai_analysis import _clean_recommendations, _prompt, analyze_surface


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
                        for i in range(13)
                    ],
                },
            }],
        }

    def test_ai_triage_resumes_after_twelve_endpoint_provider_page(self):
        def provider(_name, _prompt, _key, _model):
            return json.dumps({"recommendations": []}), 1, {}

        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-freepi-key", "deepseek-v4.1-flash")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            first = analyze_surface(self.scan)
            second = analyze_surface(
                self.scan, start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
        self.assertEqual(first["endpoint_count"], 12)
        self.assertFalse(first["coverage_complete"])
        self.assertEqual(first["next_offset"], 12)
        self.assertEqual(second["endpoint_count"], 1)
        self.assertTrue(second["coverage_complete"])
        self.assertEqual(second["candidate_endpoints"], 13)

    def test_current_program_policy_reaches_provider_prompt(self):
        sent_prompts = []

        def provider(_name, prompt, _key, _model):
            sent_prompts.append(prompt)
            return json.dumps({"recommendations": []}), 1, {}

        scan = {**self.scan, "program_policy_context": {
            "handle": "sample-program", "program_url": "https://hackerone.com/sample-program",
            "snapshot_at": "2026-12-20T00:00:00Z", "offers_bounties": True,
            "policy": "Reports must have reproducible security impact.",
        }}
        with (
            patch("hunter350.ai_analysis._configured_ai_providers",
                  return_value=([("freepi", "test-freepi-key", "deepseek-v4.1-flash")], "auto")),
            patch("hunter350.ai_analysis._provider_available", return_value=True),
            patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider),
            patch("hunter350.ai_analysis._clear_provider_failure"),
        ):
            result = analyze_surface(scan)
        self.assertEqual(result["status"], "ANALYZED")
        self.assertTrue(sent_prompts)
        self.assertIn("Reports must have reproducible security impact", sent_prompts[0])
        self.assertIn("policy_snapshot_at", sent_prompts[0])

    def test_incomplete_model_response_retries_smaller_page_and_preserves_cursor(self):
        calls = []

        def provider(_name, prompt, _key, _model):
            calls.append(prompt)
            if len(calls) == 1:
                from hunter350.ai_analysis import IncompleteProviderResponse
                raise IncompleteProviderResponse("max_output_tokens")
            return json.dumps({"recommendations": []}), 1, {}

        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-freepi-key", "deepseek-v4.1-flash")], "freepi")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            result = analyze_surface(self.scan)

        self.assertEqual(len(calls), 2)
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["endpoint_count"], 6)
        self.assertEqual(result["next_offset"], 6)
        self.assertFalse(result["coverage_complete"])

    def test_changed_ai_inventory_resets_stale_cursor(self):
        def provider(_name, _prompt, _key, _model):
            return json.dumps({"recommendations": []}), 1, {}

        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-freepi-key", "deepseek-v4.1-flash")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            result = analyze_surface(self.scan, start_offset=30, cursor_digest="stale")
        self.assertEqual(result["start_offset"], 0)

    def test_public_poc_refresh_does_not_reset_ai_cursor(self):
        # Public PoC patterns are refreshable prompt context, not endpoint
        # identity. A tips/PoC refresh between cycles must not reset the
        # endpoint pagination cursor, or triage restarts at page one after
        # every refresh and coverage can never complete.
        def provider(_name, _prompt, _key, _model):
            return json.dumps({"recommendations": []}), 1, {}

        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-freepi-key", "deepseek-v4.1-flash")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            first = analyze_surface(
                {**self.scan, "public_poc_patterns": [{"title": "pattern-a"}]},
            )
            second = analyze_surface(
                {**self.scan,
                 "public_poc_patterns": [{"title": "pattern-b"}, {"title": "pattern-c"}]},
                start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
        self.assertEqual(first["next_offset"], 12)
        self.assertEqual(second["start_offset"], 12)
        self.assertEqual(second["endpoint_count"], 1)
        self.assertTrue(second["coverage_complete"])

    def test_endpoint_discovery_order_does_not_reset_ai_cursor(self):
        # Discovery order can vary between cycles (source merge order, page
        # rotation). Pagination must slice a deterministic endpoint order so
        # a pure reorder does not restart triage from page one.
        def provider(_name, _prompt, _key, _model):
            return json.dumps({"recommendations": []}), 1, {}

        endpoints = self.scan["observations"][0]["surface_manifest"]["endpoints"]
        reordered = {
            "observations": [{
                "scope_reference": "scope-a",
                "url": "https://example.com/",
                "surface_manifest": {"endpoints": list(reversed(endpoints))},
            }],
        }
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-freepi-key", "deepseek-v4.1-flash")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=provider), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            first = analyze_surface(self.scan)
            second = analyze_surface(
                reordered,
                start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
        self.assertEqual(first["next_offset"], 12)
        self.assertEqual(second["start_offset"], 12)
        self.assertTrue(second["coverage_complete"])

    def test_ai_phase_key_ignores_scope_page_start(self):
        # The scope page advances independently of the AI sub-queue; keying
        # the AI cursor by page_start fragmented it on every page advance
        # and restarted endpoint pagination from zero.
        from hunter350.autonomous import _ai_phase_key

        first = _ai_phase_key({"scope_digest": "a" * 26, "page_start": 0})
        second = _ai_phase_key({"scope_digest": "a" * 26, "page_start": 40})
        self.assertEqual(first, second)
        self.assertNotEqual(
            first, _ai_phase_key({"scope_digest": "b" * 26, "page_start": 0}),
        )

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

    def test_ai_researches_public_sources_when_class_knowledge_is_missing(self):
        scan = {"observations": [{
            "scope_reference": "scope-a",
            "url": "https://example.com/",
            "surface_manifest": {"endpoints": [{
                "url": "https://example.com/api",
                "class_hints": ["server_side_request_forgery"],
            }]},
        }]}
        expected = {"status": "COMPLETE", "github_code_references": [], "nvd_cves": []}
        with patch("hunter350.public_research.search_public_research", return_value=expected) as research, patch("hunter350.ai_analysis._configured_ai_providers", return_value=([], "freepi")):
            result = analyze_surface(scan)
        self.assertEqual(result["status"], "SKIPPED_NO_API_KEY")
        research.assert_called_once()
        self.assertIn("server side request forgery", research.call_args.args[0][0])
        self.assertEqual(scan["public_poc_patterns"], [expected])

    def test_prompt_requests_public_poc_research_and_chain_analysis(self):
        prompt = _prompt([{"url": "https://example.com/api", "scope_reference": "scope-a"}],
                         public_patterns=[{"source": "NVD", "trust": "reported"}])
        self.assertIn("public PoCs", prompt)
        self.assertIn("vulnerability chain", prompt)
        self.assertIn("bypasses", prompt)
        self.assertIn("never treat a public PoC as authorization", prompt)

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
            "research_queries": ["IDOR public PoC research"],
            "chain_candidates": ["IDOR plus weak authorization"],
            "issue_domain": "data_integrity",
            "reportability": "LIKELY_SECURITY_REPORTABLE",
            "reportability_rule_basis": "In-scope asset; program accepts access-control reports.",
        }]}, endpoints)
        self.assertEqual(ambiguous, [])
        self.assertEqual(len(exact), 1)
        self.assertEqual(exact[0]["scope_reference"], "scope-b")
        self.assertEqual(exact[0]["research_queries"], ["IDOR public PoC research"])
        self.assertEqual(exact[0]["chain_candidates"], ["IDOR plus weak authorization"])
        self.assertEqual(exact[0]["issue_domain"], "data_integrity")
        self.assertEqual(exact[0]["reportability"], "LIKELY_SECURITY_REPORTABLE")
        self.assertIn("program accepts", exact[0]["reportability_rule_basis"])


if __name__ == "__main__":
    unittest.main()
