import unittest
from unittest.mock import patch
from hunter350.scope import ScopedAsset, url_is_in_scope
from hunter350.upstream_tools import _katana_scope_regex, _domain_in_scope, tool_status

class UpstreamToolTests(unittest.TestCase):
    def setUp(self):
        self.domain = ScopedAsset("example.com", "DOMAIN", True, True, "", "high", "scope-1", "demo")
        self.path = ScopedAsset("https://example.com/api", "URL", True, True, "", "high", "scope-2", "demo")
        self.wild = ScopedAsset("*.example.com", "WILDCARD", True, True, "", "high", "scope-3", "demo")

    def test_katana_scope_regex_preserves_exact_url_path(self):
        pattern = _katana_scope_regex(self.path)
        import re
        self.assertRegex("https://example.com/api/v1", pattern)
        self.assertNotRegex("https://example.com/admin", pattern)

    def test_katana_skips_path_scoped_url_assets_to_avoid_redirect_scope_escape(self):
        from hunter350.upstream_tools import run_katana_crawl
        result = run_katana_crawl(self.path, "https://example.com/api")
        self.assertEqual(result["status"], "SKIPPED_PATH_SCOPED_REDIRECT_BOUNDARY")
        self.assertEqual(result["endpoints"], [])

    def test_domain_crawl_regex_binds_scheme_and_default_port(self):
        import re
        pattern = _katana_scope_regex(self.domain)
        self.assertRegex("https://example.com/", pattern)
        self.assertRegex("http://example.com/", pattern)
        self.assertNotRegex("http://example.com:443/", pattern)
        self.assertNotRegex("https://example.com:80/", pattern)

    def test_wildcard_passive_results_require_subdomain_boundary(self):
        self.assertTrue(_domain_in_scope("api.example.com", self.wild))
        self.assertFalse(_domain_in_scope("notexample.com", self.wild))
        self.assertFalse(_domain_in_scope("example.com", self.wild))

    def test_tlsx_json_subject_an_is_normalized_as_sans(self):
        from hunter350.upstream_tools import run_tlsx_inventory
        raw = '{"host":"example.com","subject_cn":"example.com","subject_an":["example.com","api.example.com"],"tls_version":"tls13","cipher":"TLS_AES_128_GCM_SHA256"}'
        with patch("hunter350.upstream_tools._run", return_value=raw):
            result = run_tlsx_inventory(self.domain, ["https://example.com/"])
        self.assertEqual(result["results"][0]["sans"], ["example.com", "api.example.com"])
        self.assertEqual(result["results"][0]["tls_version"], "tls13")

    def test_tls_inventory_does_not_probe_path_scoped_url_assets(self):
        from hunter350.upstream_tools import run_tlsx_inventory
        result = run_tlsx_inventory(self.path, ["https://example.com/api"])
        self.assertEqual(result["status"], "SKIPPED_PATH_SCOPED_URL_ASSET")
        self.assertEqual(result["results"], [])

    def test_tool_status_is_inventory_only(self):
        self.assertTrue(all(row["role"] == "SIGNAL_ONLY" for row in tool_status().values()))

    def test_http_scope_rejects_out_of_path(self):
        self.assertTrue(url_is_in_scope("https://example.com/api/v1", self.path))
        self.assertFalse(url_is_in_scope("https://example.com/admin", self.path))

if __name__ == "__main__":
    unittest.main()
