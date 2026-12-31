"""Regression tests for safe endpoint inventory diagnostics."""

import unittest

from hunter350.autonomous_validation import (
    _endpoint_inventory_entry_valid,
    _inventory_skip_diagnostics,
)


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

    def test_empty_declared_methods_is_valid_unknown_method_inventory(self):
        # JS-discovered routes without an established method are legitimate
        # inventory; they are dispositioned per-endpoint downstream rather
        # than marking the whole inventory malformed.
        self.assertTrue(_endpoint_inventory_entry_valid({
            "url": "https://app.example.test/api/discovered-route",
            "declared_methods": [],
        }))
        self.assertFalse(_endpoint_inventory_entry_valid({
            "url": "https://app.example.test/api/discovered-route",
        }))

    def test_method_unknown_rows_are_counted_separately(self):
        result = _inventory_skip_diagnostics(
            [{"status": "SKIPPED_METHOD_UNKNOWN"},
             {"status": "SKIPPED_METHOD_UNKNOWN"},
             {"status": "SKIPPED_UNSAFE_METHODS"}],
            [{"inventory_truncated": False, "pagination_complete": True}],
            False, 3, 0,
        )
        self.assertEqual(result["method_unknown_endpoint_count"], 2)
        self.assertEqual(result["unsafe_method_endpoint_count"], 1)
        self.assertEqual(result["inventory_truncation_reasons"], [])


if __name__ == "__main__":
    unittest.main()
