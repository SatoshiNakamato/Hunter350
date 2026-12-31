"""Runtime endpoint queue admits only currently scoped HTTPS-safe candidates."""
import unittest

from hunter350.autonomous_validation import _safe_endpoints
from hunter350.scope import ScopedAsset


class EndpointRuntimeFilteringTests(unittest.TestCase):
    def setUp(self):
        self.domain = ScopedAsset(
            identifier="api.example.test", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="domain-ref",
            program_handle="demo",
        )

    def test_manifest_candidates_are_bound_upgraded_and_method_filtered(self):
        scan_result = {"observations": [{
            "scope_reference": "domain-ref",
            "surface_manifest": {"endpoints": [
                {"url": "http://api.example.test/v1/users?token=secret", "declared_methods": ["GET"],
                 "query_parameter_names": ["token"], "source": "html"},
                {"url": "http://api.example.test/v1/remove", "declared_methods": ["DELETE"]},
                {"url": "http://evil.example.test/v1/users", "declared_methods": ["GET"]},
                {"url": "https://api.example.test:444/private", "declared_methods": ["GET"]},
            ]},
        }]}
        rows = _safe_endpoints(scan_result, [self.domain], 20)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://api.example.test/v1/users")
        self.assertEqual(rows[0]["scope_reference"], "domain-ref")
        self.assertEqual(rows[0]["query_parameter_names"], ["token"])
        self.assertNotIn("secret", rows[0]["url"])

    def test_http_only_url_scope_is_not_upgraded_to_https(self):
        http_asset = ScopedAsset(
            identifier="http://api.example.test/v1", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="http-only",
            program_handle="demo",
        )
        rows = _safe_endpoints({"observations": [{
            "scope_reference": "http-only",
            "surface_manifest": {"endpoints": [{
                "url": "http://api.example.test/v1/users", "declared_methods": ["GET"],
            }]},
        }]}, [http_asset], 20)
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
