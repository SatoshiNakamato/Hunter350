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

    def test_endpoint_pages_resume_until_inventory_is_complete(self):
        html = "".join(
            f'<a href="/api/resource-{index}?id={index}">item</a>'
            for index in range(5)
        )
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, html, "text/html")):
            first = discover_surface("https://example.com/", self.asset,
                                     max_endpoints=2, delay=0)
            second = discover_surface("https://example.com/", self.asset,
                                      max_endpoints=2, delay=0,
                                      surface_cursor=first["next_surface_cursor"])
            third = discover_surface("https://example.com/", self.asset,
                                     max_endpoints=2, delay=0,
                                     surface_cursor=second["next_surface_cursor"])

        self.assertEqual([len(first["endpoints"]), len(second["endpoints"]), len(third["endpoints"])],
                         [2, 2, 1])
        self.assertTrue(first["inventory_truncated"])
        self.assertTrue(second["inventory_truncated"])
        self.assertTrue(third["surface_complete"])
        self.assertFalse(third["inventory_truncated"])

    def test_exact_endpoint_page_size_is_not_misreported_as_truncated(self):
        html = "".join(
            f'<a href="/api/resource-{index}?id={index}">item</a>'
            for index in range(50)
        )
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, html, "text/html")):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertEqual(len(result["endpoints"]), 50)
        self.assertFalse(result["endpoint_inventory_truncated"])
        self.assertTrue(result["surface_complete"])

    def test_external_dependency_is_passive_context_only(self):
        html = '<a href="https://identity.vendor.test/oauth/authorize">identity</a>'
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, html, "text/html")) as fetch:
            result = discover_surface(
                "https://example.com/", self.asset, delay=0,
                program_assets=[self.asset],
            )
        self.assertEqual(fetch.call_count, 1)
        node = result["external_references"][0]
        self.assertEqual(node["host"], "identity.vendor.test")
        self.assertEqual(node["scope_status"], "OUT_OF_SCOPE")
        self.assertTrue(node["context_only"])
        self.assertFalse(node["interaction_allowed"])
        self.assertNotIn("url", node)

    def test_truncated_source_document_never_claims_surface_complete(self):
        html = '<a href="/api/users">users</a>'
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, html, "text/html; hunter350-truncated")):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertTrue(result["document_content_truncated"])
        self.assertFalse(result["surface_complete"])
        self.assertTrue(result["inventory_truncated"])

    def test_failed_seed_fetch_never_claims_complete_surface(self):
        with patch("hunter350.surface._fetch_text",
                   return_value=(503, "", "text/html")):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertFalse(result["surface_complete"])
        self.assertTrue(result["inventory_truncated"])
        self.assertTrue(result["source_fetch_failures"])

    def test_surface_stops_and_reports_retry_after_on_rate_limit(self):
        with patch("hunter350.surface._fetch_text",
                   return_value=(429, "", "text/html; hunter350-rate-limited=120")):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after_seconds"], 120)
        self.assertFalse(result["surface_complete"])

    def test_exact_endpoint_page_capacity_is_not_reported_as_truncated(self):
        links = "".join(
            f'<a href="/api/exact-{index}?id={index}">item</a>'
            for index in range(50)
        )
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, links, "text/html")):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertEqual(len(result["endpoints"]), 50)
        self.assertFalse(result["endpoint_inventory_truncated"])
        self.assertTrue(result["surface_complete"])


if __name__ == "__main__":
    unittest.main()
