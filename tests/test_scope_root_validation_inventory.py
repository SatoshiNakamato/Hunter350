import unittest

from hunter350.autonomous import _ensure_scope_root_validation_endpoints


class ScopeRootValidationInventoryTests(unittest.TestCase):
    def test_adds_exact_https_scope_root_when_surface_has_no_routes(self):
        inventory = {"observations": [{
            "url": "https://app.example.test/",
            "scope_reference": "scope-123",
            "surface_manifest": {"endpoints": []},
        }]}

        self.assertEqual(_ensure_scope_root_validation_endpoints(inventory), 1)
        endpoint = inventory["observations"][0]["surface_manifest"]["endpoints"][0]
        self.assertEqual(endpoint["url"], "https://app.example.test/")
        self.assertEqual(endpoint["source"], "scope_root_fallback")
        self.assertEqual(endpoint["declared_methods"], ["GET", "HEAD", "OPTIONS"])

    def test_does_not_add_query_or_fragment_roots_or_missing_scope(self):
        inventory = {"observations": [
            {"url": "https://app.example.test/?token=redacted", "scope_reference": "scope-1"},
            {"url": "https://app.example.test/#fragment", "scope_reference": "scope-2"},
            {"url": "https://app.example.test/", "scope_reference": ""},
        ]}

        self.assertEqual(_ensure_scope_root_validation_endpoints(inventory), 0)
        self.assertTrue(all(
            not row.get("surface_manifest", {}).get("endpoints")
            for row in inventory["observations"]
        ))

    def test_does_not_duplicate_existing_exact_root_endpoint(self):
        root = "https://app.example.test/"
        inventory = {"observations": [{
            "url": root,
            "scope_reference": "scope-123",
            "surface_manifest": {"endpoints": [{"url": root, "source": "browser"}]},
        }]}

        self.assertEqual(_ensure_scope_root_validation_endpoints(inventory), 0)
        self.assertEqual(len(inventory["observations"][0]["surface_manifest"]["endpoints"]), 1)


if __name__ == "__main__":
    unittest.main()
