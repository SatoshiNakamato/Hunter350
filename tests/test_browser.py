import unittest
from unittest.mock import patch

from hunter350.browser import _candidate, _clean_url, _merge_endpoints, run_browser_recon
from hunter350.scope import ScopedAsset


class BrowserReconTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="app.example.test", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="Automated security testing is permitted.",
            max_severity="high", scope_reference="asset-1", program_handle="demo",
        )

    def test_browser_url_requires_https_and_current_scope(self):
        with patch("hunter350.browser._public_host", return_value=True):
            self.assertEqual(_clean_url("/api/users?id=secret", "https://app.example.test/", [self.asset]),
                             "https://app.example.test/api/users")
            self.assertIsNone(_clean_url("https://outside.example/api/users",
                                         "https://app.example.test/", [self.asset]))
            self.assertIsNone(_clean_url("http://app.example.test/api/users",
                                         "https://app.example.test/", [self.asset]))

    def test_out_of_scope_hostname_is_rejected_before_dns_lookup(self):
        with patch("hunter350.browser._public_host") as dns:
            self.assertIsNone(_clean_url("https://outside.example/api/users",
                                         "https://app.example.test/", [self.asset]))
        dns.assert_not_called()

    def test_candidate_keeps_parameter_names_but_not_values(self):
        with patch("hunter350.browser._public_host", return_value=True):
            row = _candidate("https://app.example.test/api/users?id=private-value",
                             "browser_fetch", "GET", [self.asset])
        self.assertEqual(row["query_parameter_names"], ["id"])
        self.assertNotIn("private-value", repr(row))
        self.assertEqual(row["declared_methods"], ["GET"])

    def test_browser_manifest_merges_without_duplicates(self):
        observation = {"surface_manifest": {"endpoints": [
            {"url": "https://app.example.test/api/users"}
        ]}}
        new = {"url": "https://app.example.test/api/orders", "source": "browser_fetch"}
        added = _merge_endpoints(observation, [new, new])
        self.assertEqual(added, 1)
        self.assertEqual(len(observation["surface_manifest"]["endpoints"]), 2)

    def test_missing_playwright_is_reported_without_crashing_the_worker(self):
        raw = {"attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "app.example.test",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "reference": "asset-1",
        }}
        scan = {"observations": [{
            "url": "https://app.example.test/",
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": []},
        }]}
        with patch("hunter350.browser.fetch_structured_scopes", return_value=[raw]), \
             patch("hunter350.browser._public_host", return_value=True):
            result = run_browser_recon(
                {"handle": "demo", "policy": "Automated security testing is permitted."},
                scan,
            )
        self.assertEqual(result["status"], "BROWSER_UNAVAILABLE")
        self.assertEqual(result["pages_rendered"], 0)

    def test_unclear_policy_blocks_browser_before_scope_or_network_calls(self):
        with patch("hunter350.browser.fetch_structured_scopes") as scopes:
            result = run_browser_recon({"handle": "demo", "policy": "Testing permitted."},
                                       {"observations": []})
        self.assertEqual(result["status"], "BLOCKED_POLICY")
        scopes.assert_not_called()


if __name__ == "__main__":
    unittest.main()
