"""Regression tests for fair scope pagination and HTTPS-only inventory."""

import unittest

from hunter350.autonomous import _scope_page_can_advance
from hunter350.autonomous_validation import _safe_endpoints
from hunter350.scope import ScopedAsset


class ScopePaginationProgressTests(unittest.TestCase):
    def test_scope_page_advances_when_asset_page_is_complete(self):
        self.assertTrue(_scope_page_can_advance({"page_complete": True}))

    def test_incomplete_asset_page_does_not_advance(self):
        self.assertFalse(_scope_page_can_advance({"page_complete": False}))
        self.assertFalse(_scope_page_can_advance({}))


class HttpsInventoryPromotionTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="https://example.com",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="critical",
            scope_reference="scope-a",
            program_handle="sample-program",
        )

    def _scan(self, url):
        return {
            "observations": [{
                "scope_reference": "scope-a",
                "surface_manifest": {
                    "endpoints": [{
                        "url": url,
                        "declared_methods": ["GET"],
                        "query_parameter_names": [],
                    }],
                },
            }],
        }

    def test_standard_http_discovery_is_promoted_to_https_without_http_request(self):
        rows = _safe_endpoints(
            self._scan("http://example.com/api/users"), [self.asset], 10
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://example.com/api/users")

    def test_nonstandard_http_port_is_not_assumed_to_support_https(self):
        rows = _safe_endpoints(
            self._scan("http://example.com:8080/api/users"), [self.asset], 10
        )
        self.assertEqual(rows, [])

    def test_promoted_https_url_is_still_checked_against_exact_scope(self):
        rows = _safe_endpoints(
            self._scan("http://outside.example/api/users"), [self.asset], 10
        )
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
