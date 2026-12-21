"""FreePI coverage policy tests; provider calls are mocked."""
import json
import unittest
from unittest.mock import patch

from hunter350.ai_analysis import _selective_freepi_required, analyze_surface


class SelectiveFreePITests(unittest.TestCase):
    def test_routine_inventory_uses_deterministic_path_without_freepi(self):
        scan = {
            "ai_usage_policy": "selective",
            "observations": [{
                "scope_reference": "scope-a",
                "surface_manifest": {"endpoints": [{
                    "url": "https://example.com/about",
                    "class_hints": [], "query_parameter_names": [],
                    "declared_methods": ["GET"],
                }]},
            }],
        }
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   side_effect=AssertionError("FreePI must not be called")):
            result = analyze_surface(scan)
        self.assertEqual(result["status"], "SKIPPED_LOW_VALUE_DETERMINISTIC_RESEARCH")
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["providers_attempted"], [])

    def test_always_policy_runs_freepi_for_routine_inventory(self):
        scan = {
            "ai_usage_policy": "always",
            "observations": [{
                "scope_reference": "scope-a",
                "surface_manifest": {"endpoints": [{
                    "url": "https://example.com/about",
                    "class_hints": [], "query_parameter_names": [],
                    "declared_methods": ["GET"],
                }]},
            }],
        }
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-key", "deepseek-v4.1-flash")], "freepi")), \\
             patch("hunter350.ai_analysis._provider_available", return_value=True), \\
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=(json.dumps({"recommendations": []}), 1, {})), \\
             patch("hunter350.ai_analysis._clear_provider_failure"):
            result = analyze_surface(scan)
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["provider"], "freepi")

    def test_high_impact_class_qualifies_for_freepi(self):
        self.assertTrue(_selective_freepi_required([{
            "url": "https://example.com/api/users",
            "class_hints": ["idor"],
        }]))

    def test_sensitive_mutation_surface_qualifies_for_freepi(self):
        self.assertTrue(_selective_freepi_required([{
            "url": "https://example.com/api/accounts",
            "class_hints": [],
            "query_parameter_names": ["account_id"],
            "declared_methods": ["POST"],
            "form_field_names": ["role"],
        }]))

    def test_deferred_high_value_work_can_override_routine_inventory_gate(self):
        scan = {
            "ai_usage_policy": "selective",
            "force_ai_analysis": True,
            "public_poc_patterns": [{"source": "stored public reference"}],
            "observations": [{
                "scope_reference": "scope-a",
                "surface_manifest": {"endpoints": [{
                    "url": "https://example.com/about",
                    "class_hints": [], "query_parameter_names": [],
                    "declared_methods": ["GET"],
                }]},
            }],
        }
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-key", "deepseek-v4.1-flash")], "freepi")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=(json.dumps({"recommendations": []}), 1, {})), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            result = analyze_surface(scan)
        self.assertEqual(result["status"], "ANALYZED")
        self.assertEqual(result["provider"], "freepi")


if __name__ == "__main__":
    unittest.main()


class CompoundHintCanonicalizationTests(unittest.TestCase):
    """Compound hints must fund triage for their canonical high-impact class."""

    def test_compound_csrf_hint_funds_triage(self):
        self.assertTrue(_selective_freepi_required([{
            "url": "https://target.example.com/session",
            "class_hints": ["csrf-token-reflection"],
        }]))

    def test_canonical_and_unrelated_hints_unchanged(self):
        self.assertTrue(_selective_freepi_required([{
            "url": "https://target.example.com/session",
            "class_hints": ["csrf"],
        }]))
        self.assertFalse(_selective_freepi_required([{
            "url": "https://target.example.com/info",
            "class_hints": ["clickjacking"],
        }]))
