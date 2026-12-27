"""Regression tests for safe endpoint inventory diagnostics."""

import unittest

from hunter350.autonomous_validation import (
    _endpoint_inventory_entry_valid,
    _inventory_skip_diagnostics,
    _safe_endpoints,
)
from hunter350.scope import ScopedAsset


class InventorySkipDiagnosticsTests(unittest.TestCase):
    def test_http_is_valid_inventory_syntax_but_not_an_eligible_https_request(self):
        self.assertTrue(_endpoint_inventory_entry_valid({
            "url": "http://app.example.test/api/status",
            "declared_methods": ["GET"],
        }))
        self.assertTrue(_endpoint_inventory_entry_valid({
            "url": "https://app.example.test/api/status",
            "declared_methods": ["GET"],
        }))
        self.assertFalse(_endpoint_inventory_entry_valid({
            "url": "ftp://app.example.test/api/status",
            "declared_methods": ["GET"],
        }))

    def test_http_discovery_upgrades_only_for_exact_domain_scope(self):
        domain = ScopedAsset(
            identifier="app.example.test", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="domain-1",
            program_handle="sample",
        )
        exact_http_url = ScopedAsset(
            identifier="http://app.example.test/api/status", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="url-1",
            program_handle="sample",
        )
        scan = {"observations": [{
            "scope_reference": "domain-1",
            "surface_manifest": {"endpoints": [{
                "url": "http://app.example.test/api/status?source=inventory",
                "declared_methods": ["GET"],
                "query_parameter_names": ["source"],
            }]},
        }]}
        rows = _safe_endpoints(scan, [exact_http_url, domain], 10)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://app.example.test/api/status")
        self.assertEqual(rows[0]["scope_reference"], "domain-1")
        self.assertEqual(rows[0]["query_parameter_names"], ["source"])

        # URL scope binds scheme exactly; do not silently upgrade it.
        scan["observations"][0]["scope_reference"] = "url-1"
        rows = _safe_endpoints(scan, [exact_http_url, domain], 10)
        self.assertEqual(rows, [])

    def test_http_rows_are_counted_as_skipped_without_becoming_safe_https_targets(self):
        skips = [
            {"status": "SKIPPED_UNSUPPORTED_SCHEME"},
            {"status": "SKIPPED_UNSUPPORTED_SCHEME"},
            {"status": "SKIPPED_UNSAFE_METHODS"},
        ]
        result = _inventory_skip_diagnostics(
            skips, [{"inventory_truncated": False, "pagination_complete": True}],
            False, 3, 0,
        )
        self.assertEqual(result["unsupported_scheme_endpoint_count"], 2)
        self.assertEqual(result["http_endpoints_skipped_https_required"], 2)
        self.assertEqual(result["unsafe_method_endpoint_count"], 1)
        self.assertEqual(result["safe_https_endpoint_count"], 0)
        self.assertEqual(result["inventory_truncation_reasons"], [])

    def test_truncation_reasons_are_distinct_from_scheme_skip_counts(self):
        result = _inventory_skip_diagnostics(
            [{"status": "SKIPPED_UNSUPPORTED_SCHEME"}],
            [{"inventory_truncated": True, "pagination_complete": False,
              "cycle_complete": False, "has_more": True}],
            True, 1001, 0,
        )
        self.assertEqual(result["unsupported_scheme_endpoint_count"], 1)
        self.assertIn("MALFORMED_OR_INCOMPLETE_ENDPOINT_INVENTORY",
                      result["inventory_truncation_reasons"])
        self.assertIn("ENDPOINT_INVENTORY_LIMIT_EXCEEDED",
                      result["inventory_truncation_reasons"])
        self.assertIn("MANIFEST_MARKED_INVENTORY_TRUNCATED",
                      result["inventory_truncation_reasons"])
        self.assertIn("SCOPE_PAGINATION_NOT_COMPLETE",
                      result["inventory_truncation_reasons"])


if __name__ == "__main__":
    unittest.main()
