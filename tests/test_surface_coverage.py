"""Coverage metadata tests for bounded discovery inventories."""
import unittest
from unittest.mock import patch

from hunter350.scope import ScopedAsset
from hunter350.surface import discover_surface


class SurfaceCoverageTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="https://example.com",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="critical",
            scope_reference="scope-1",
            program_handle="sample-program",
        )

    def test_surface_reports_endpoint_inventory_truncation(self):
        links = "".join(
            f'<a href="/api/resource-{index}?id={index}">item</a>'
            for index in range(55)
        )
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, links, "text/html")):
            result = discover_surface("https://example.com/", self.asset, delay=0)

        self.assertEqual(len(result["endpoints"]), 50)
        self.assertTrue(result["endpoint_inventory_truncated"])
        self.assertTrue(result["inventory_truncated"])

    def test_surface_does_not_mark_small_inventory_truncated(self):
        html = '<a href="/api/users?id=1">users</a>'
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, html, "text/html")):
            result = discover_surface("https://example.com/", self.asset, delay=0)

        self.assertEqual(len(result["endpoints"]), 1)
        self.assertFalse(result["endpoint_inventory_truncated"])
        self.assertFalse(result["inventory_truncated"])


if __name__ == "__main__":
    unittest.main()
