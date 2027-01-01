"""Coverage metadata tests for bounded discovery inventories."""
import unittest
from unittest.mock import patch

from hunter350.autonomous_validation import _safe_endpoints
from hunter350.browser import _xss_candidates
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

    def test_discovery_validation_and_browser_handoff_preserves_only_known_get_routes(self):
        html = (
            '<a href="/search?q=term">search</a>'
            '<form action="/api/write" method="POST"><input name="id"></form>'
            '<script src="/assets/app.js"></script>'
        )
        javascript = (
            'fetch("/api/v1/search?q=term"); '
            'fetch("/api/v1/write?id=1", {method: "POST"}); '
            'const unknown = "/api/v1/unknown?id=1";'
        )

        def fetch(url, *_args):
            if url.endswith("/assets/app.js"):
                return 200, javascript, "application/javascript"
            return 200, html, "text/html"

        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            surface = discover_surface(
                "https://example.com/", self.asset, delay=0,
            )

        scan_result = {
            "observations": [{
                "scope_reference": "scope-1",
                "surface_manifest": surface,
            }],
        }
        validated = _safe_endpoints(scan_result, [self.asset], 20)
        browser_candidates = _xss_candidates(validated)

        self.assertEqual(
            {row["url"] for row in validated},
            {"https://example.com/search", "https://example.com/api/v1/search"},
        )
        self.assertEqual(
            {row["url"] for row in browser_candidates},
            {"https://example.com/search", "https://example.com/api/v1/search"},
        )
        methods = {row["url"]: row["declared_methods"] for row in surface["endpoints"]}
        self.assertEqual(methods["https://example.com/search"], ["GET"])
        self.assertEqual(methods["https://example.com/api/write"], ["POST"])
        self.assertEqual(methods["https://example.com/api/v1/search"], ["GET"])
        self.assertEqual(methods["https://example.com/api/v1/write"], ["POST"])
        self.assertEqual(methods["https://example.com/api/v1/unknown"], [])

    def test_surface_reports_endpoint_inventory_truncation(self):
        links = "".join(
            f'<a href="/api/resource-{index}?id={index}">item</a>'
            for index in range(55)
        )
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, links, "text/html")):
            result = discover_surface("https://example.com/", self.asset, max_endpoints=50, delay=0)

        self.assertEqual(len(result["endpoints"]), 50)
        self.assertTrue(result["endpoint_inventory_truncated"])
        self.assertTrue(result["inventory_truncated"])

    def test_default_surface_page_exceeds_legacy_fifty_endpoint_ceiling(self):
        html = "".join(
            f'<a href="/api/resource-{index}?id={index}">item</a>'
            for index in range(75)
        )
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, html, "text/html")):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertEqual(len(result["endpoints"]), 75)
        self.assertFalse(result["endpoint_inventory_truncated"])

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

    def test_surface_is_not_complete_until_full_wordlist_page_sequence_finishes(self):
        html = '<a href="/api/users?id=1">users</a>'
        incomplete = {
            "candidates": [{"url": "https://example.com/admin", "source": "hunter350_wordlist"}],
            "next_offset": 100, "total_words": 119600, "complete": False,
            "wordlist_digest": "a" * 64,
        }
        with patch("hunter350.surface._fetch_text",
                   return_value=(200, html, "text/html")), \
             patch("hunter350.surface.wordlist_candidate_page", return_value=incomplete):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertTrue(result["surface_complete"])
        self.assertFalse(result["full_inventory_complete"])
        self.assertTrue(result["wordlist_inventory_truncated"])
        self.assertFalse(result["inventory_truncated"])

    def test_wordlist_cursor_pages_forward_independently_of_surface_cursor(self):
        html_first = '<a href="/api/users?id=1">users</a>'
        html_second = '<a href="/api/accounts?id=1">accounts</a>'
        with patch("hunter350.surface._fetch_text", side_effect=[
            (200, html_first, "text/html"),
            (200, html_second, "text/html"),
        ]):
            first = discover_surface("https://example.com/", self.asset, delay=0)
            second = discover_surface(
                "https://example.com/", self.asset, delay=0,
                surface_cursor={
                    "inventory_digest": first["inventory_digest"],
                    "cursor": first["next_surface_cursor"],
                },
            )
        self.assertEqual(first["wordlist_candidate_count"], 100)
        self.assertEqual(second["wordlist_candidate_count"], 100)
        self.assertGreaterEqual(
            second["wordlist_candidates"][0]["wordlist_index"],
            first["wordlist_next_offset"],
        )
        self.assertGreater(second["wordlist_next_offset"], first["wordlist_next_offset"])
        self.assertEqual(first["wordlist_digest"], second["wordlist_digest"])
        self.assertFalse(second["wordlist_complete"])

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


    def test_javascript_rate_limit_stops_later_source_requests(self):
        html = "".join(
            f'<script src="/static/app-{index}.js"></script>'
            for index in range(4)
        )
        calls = []
        def fetch(url, timeout):
            calls.append(url)
            if url == "https://example.com/":
                return 200, html, "text/html"
            if url.endswith("app-0.js"):
                return 429, "", "application/javascript; hunter350-rate-limited=90"
            return 200, "const route = '/api/users';", "application/javascript"
        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            result = discover_surface("https://example.com/", self.asset, delay=0)
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after_seconds"], 90)
        self.assertEqual(calls, ["https://example.com/", "https://example.com/static/app-0.js"])
        self.assertFalse(result["surface_cycle_complete"])

    def test_surface_cursor_keeps_stable_inventory_digest_across_script_pages(self):
        html = "".join(f'<script src="/static/app-{i}.js"></script>' for i in range(4))
        def fetch(url, timeout):
            if url.endswith(".js"):
                return 200, "const route = '/api/users';", "application/javascript"
            return 200, html, "text/html"
        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            first = discover_surface("https://example.com/", self.asset,
                                     max_scripts=3, delay=0)
        self.assertFalse(first["surface_cycle_complete"])
        cursor = {
            "inventory_digest": first["inventory_digest"],
            "cursor": first["next_surface_cursor"],
        }
        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            second = discover_surface("https://example.com/", self.asset,
                                      max_scripts=3, delay=0, surface_cursor=cursor)
        self.assertEqual(first["inventory_digest"], second["inventory_digest"])
        self.assertTrue(second["surface_cycle_complete"])
        self.assertTrue(second["surface_complete"])

    def test_source_fetch_failure_persists_across_pages_and_retries_next_cycle(self):
        html = "".join(f'<script src="/static/app-{i}.js"></script>' for i in range(4))
        failed_once = {"value": False}
        def fetch(url, timeout):
            if url.endswith("app-0.js") and not failed_once["value"]:
                failed_once["value"] = True
                return 404, "", "application/javascript"
            if url.endswith(".js"):
                return 200, "const route = '/api/users';", "application/javascript"
            return 200, html, "text/html"

        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            first = discover_surface("https://example.com/", self.asset,
                                     max_scripts=3, delay=0)
        cursor = {"inventory_digest": first["inventory_digest"],
                  "cursor": first["next_surface_cursor"]}
        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            second = discover_surface("https://example.com/", self.asset,
                                      max_scripts=3, delay=0, surface_cursor=cursor)
        self.assertTrue(second["surface_cycle_complete"])
        self.assertFalse(second["surface_complete"])
        self.assertEqual(second["unresolved_source_failures"], 1)

        cursor = {"inventory_digest": second["inventory_digest"],
                  "cursor": second["next_surface_cursor"]}
        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            third = discover_surface("https://example.com/", self.asset,
                                     max_scripts=3, delay=0, surface_cursor=cursor)
        cursor = {"inventory_digest": third["inventory_digest"],
                  "cursor": third["next_surface_cursor"]}
        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            fourth = discover_surface("https://example.com/", self.asset,
                                      max_scripts=3, delay=0, surface_cursor=cursor)
        self.assertTrue(fourth["surface_complete"])
        self.assertEqual(fourth["unresolved_source_failures"], 0)


if __name__ == "__main__":
    unittest.main()


class JsTemplateLiteralRouteTests(unittest.TestCase):
    """Dashboard SPA bundles declare API routes as JS template literals
    (``fetch(`/api/sites/${siteId}`)``). Discovery must canonicalize those
    segments to ``{param}`` templates so persisted inventory can match a
    concrete operator-owned fixture URL later."""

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

    def test_js_template_literal_routes_normalized_to_path_templates(self):
        html = '<script src="/assets/app.js"></script>'
        javascript = (
            'fetch(`/api/sites/${siteId}`); '
            'axios.get(`/api/accounts/${accountId}/sites/${siteId}`);'
        )

        def fetch(url, *_args):
            if url.endswith("/assets/app.js"):
                return 200, javascript, "application/javascript"
            return 200, html, "text/html"

        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            surface = discover_surface("https://example.com/", self.asset, delay=0)

        urls = {row["url"]: row for row in surface.get("endpoints", [])}
        self.assertIn("https://example.com/api/sites/{param}", urls)
        self.assertIn(
            "https://example.com/api/accounts/{param}/sites/{param}", urls)
        self.assertEqual(
            urls["https://example.com/api/sites/{param}"].get("declared_methods"),
            ["GET"])
        self.assertTrue(all("${" not in url for url in urls))
