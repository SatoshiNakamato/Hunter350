import json
import unittest
from unittest.mock import patch

from hunter350.scope import ScopedAsset
from hunter350.surface import _javascript_signals, _record, discover_surface


class SurfaceMappingTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="app.example.test",
            asset_type="DOMAIN",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="Automated testing is permitted.",
            max_severity="high",
            scope_reference="asset-1",
            program_handle="sample",
        )

    def test_extracts_only_in_scope_api_paths_and_parameter_names(self):
        item = _record("/api/users?id=123&token=secret", "https://app.example.test/",
                       "html", self.asset)
        self.assertEqual(item["url"], "https://app.example.test/api/users")
        self.assertEqual(item["query_parameter_names"], ["id", "token"])
        self.assertNotIn("123", str(item))
        self.assertNotIn("secret", str(item))

    def test_rejects_external_hosts_and_out_of_scope_paths(self):
        self.assertIsNone(_record("https://third-party.test/api/users",
                                  "https://app.example.test/", "html", self.asset))
        narrow_asset = ScopedAsset(
            identifier="https://app.example.test/allowed/", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="asset-2",
            program_handle="sample",
        )
        self.assertIsNone(_record("/outside/api/users",
                                  "https://app.example.test/allowed/",
                                  "html", narrow_asset))

    def test_discovery_fetches_only_same_origin_scripts_and_never_endpoint_routes(self):
        html = ('<html><script src="/assets/app.js"></script>'
                '<script src="https://cdn.third-party.test/vendor.js"></script>'
                '<a href="/api/users?account=mine">users</a>'
                '<form action="/api/profile"></form><form method="post" action="/api/upload"><input type="file" name="attachment"></form></html>')
        js = 'const a="/api/orders"; const b="https://api.other.test/api/admin"; element.innerHTML = location.hash;'
        with patch("hunter350.surface._fetch_text", side_effect=[
            (200, html, "text/html"), (200, js, "application/javascript")
        ]) as fetch, patch("hunter350.surface.time.sleep"):
            result = discover_surface("https://app.example.test/", self.asset, delay=1)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(fetch.call_args_list[1].args[0], "https://app.example.test/assets/app.js")
        self.assertEqual(result["endpoint_requests_made"], 0)
        self.assertGreaterEqual(result["code_signal_count"], 1)
        urls = [row["url"] for row in result["endpoints"]]
        self.assertIn("https://app.example.test/api/users", urls)
        self.assertIn("https://app.example.test/api/profile", urls)
        self.assertIn("https://app.example.test/api/orders", urls)
        upload = next(row for row in result["endpoints"] if row["url"].endswith("/api/upload"))
        self.assertEqual(upload["declared_methods"], ["POST"])
        self.assertTrue(upload["file_upload"])
        self.assertEqual(upload["form_field_names"], ["attachment"])
        self.assertFalse(any("third-party" in url or "other.test" in url for url in urls))

    def test_openapi_document_is_read_only_and_paths_are_inventory_only(self):
        html = '<html><a href="/openapi.json">API description</a></html>'
        spec = json.dumps({
            "openapi": "3.0.0",
            "paths": {
                "/api/users": {"get": {"parameters": [{"name": "account_id", "in": "query"}]}, "post": {}},
                "/api/orders/{order_id}": {"parameters": [{"name": "order_id", "in": "path"}], "get": {}},
                "/api/files": {"post": {"requestBody": {"content": {"multipart/form-data": {"schema": {"type": "object"}}}}}},
                "https://outside.test/api/admin": {"get": {}},
            },
        })
        with patch("hunter350.surface._fetch_text", side_effect=[
            (200, html, "text/html"), (200, spec, "application/json")
        ]) as fetch, patch("hunter350.surface.time.sleep"):
            result = discover_surface("https://app.example.test/", self.asset)
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(result["requests"], 2)
        self.assertEqual(result["endpoint_requests_made"], 0)
        self.assertEqual(result["openapi_documents"][0]["paths_discovered"], 3)
        files = next(row for row in result["endpoints"] if row["url"].endswith("/api/files"))
        self.assertTrue(files["file_upload"])
        self.assertIn("multipart/form-data", files["request_content_types"])
        users = next(row for row in result["endpoints"] if row["url"].endswith("/api/users"))
        self.assertEqual(users["declared_methods"], ["GET", "POST"])
        self.assertEqual(users["query_parameter_names"], ["account_id"])
        orders = next(row for row in result["endpoints"] if "/api/orders/" in row["url"])
        self.assertEqual(orders["path_parameter_names"], ["order_id"])

    def test_javascript_static_signals_redact_secret_values(self):
        source = '''
        const api_key = "super-secret-value-that-must-not-escape";
        element.innerHTML = location.hash;
        eval(userInput);
        window.postMessage(payload, "*");
        '''
        signals = _javascript_signals(source, "https://app.example.test/assets/app.js")
        kinds = {item["type"] for item in signals}
        self.assertIn("possible_client_secret", kinds)
        self.assertIn("dom_html_sink", kinds)
        self.assertIn("dynamic_code_execution", kinds)
        self.assertIn("wildcard_postmessage", kinds)
        self.assertNotIn("super-secret-value-that-must-not-escape", repr(signals))
        self.assertTrue(all(item["status"].startswith("STATIC_SIGNAL_ONLY") for item in signals))

    def test_no_network_when_seed_is_out_of_scope(self):
        with patch("hunter350.surface._fetch_text") as fetch:
            result = discover_surface("https://outside.example.test/", self.asset)
        fetch.assert_not_called()
        self.assertEqual(result["status"], "BLOCKED_SCOPE")
        self.assertEqual(result["requests"], 0)


if __name__ == "__main__":
    unittest.main()
