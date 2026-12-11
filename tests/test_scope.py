import unittest
from hunter350.scope import (
    ScopeError, observation_targets, scope_asset_from_api, url_is_in_scope,
)

def asset(kind="URL", identifier="https://api.example.com/v1"):
    return scope_asset_from_api({
        "id": "55", "attributes": {
            "asset_type": kind, "asset_identifier": identifier,
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "max_severity": "high", "instruction": "Test safely"
        }
    }, "example")

class ScopeTests(unittest.TestCase):
    def test_exact_url_scope_keeps_path_boundary(self):
        item = asset()
        self.assertTrue(url_is_in_scope("https://api.example.com/v1/users", item))
        self.assertFalse(url_is_in_scope("https://api.example.com/v10", item))
        self.assertFalse(url_is_in_scope("https://evil.example.com/v1", item))

    def test_domain_scope_is_exact_host(self):
        item = asset("DOMAIN", "example.com")
        self.assertEqual(observation_targets(item), ["https://example.com/"])
        self.assertFalse(url_is_in_scope("https://sub.example.com/", item))

    def test_wildcard_is_not_expanded_or_guessed(self):
        item = asset("WILDCARD", "*.example.com")
        self.assertEqual(observation_targets(item), [])

    def test_ineligible_asset_is_never_observed(self):
        raw = {"attributes": {"asset_type": "DOMAIN", "asset_identifier": "example.com",
            "eligible_for_submission": True, "eligible_for_bounty": False}}
        item = scope_asset_from_api(raw, "example")
        self.assertEqual(observation_targets(item), [])

    def test_rejects_non_https_target(self):
        item = asset()
        self.assertFalse(url_is_in_scope("http://api.example.com/v1", item))

    def test_rejects_unlisted_nonstandard_port(self):
        item = asset()
        self.assertFalse(url_is_in_scope("https://api.example.com:8443/v1/users", item))
        self.assertTrue(url_is_in_scope("https://api.example.com:443/v1/users", item))

    def test_unsupported_scope_types_are_skipped(self):
        raw = {"attributes": {"asset_type": "CIDR", "asset_identifier": "192.0.2.0/24"}}
        self.assertIsNone(scope_asset_from_api(raw, "example"))

if __name__ == "__main__":
    unittest.main()
