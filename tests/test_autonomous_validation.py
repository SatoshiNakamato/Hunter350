import unittest
from unittest.mock import patch

from hunter350.autonomous_validation import run_autonomous_live_checks


class FakeAsset:
    scope_reference = "asset-1"
    eligible_for_submission = True
    eligible_for_bounty = True
    instruction = ""


class AutonomousLiveValidationTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "demo",
            "policy": "Automated security testing is permitted within scope.",
        }
        self.scan = {"observations": [{
            "scope_reference": "asset-1",
            "surface_manifest": {"endpoints": [
                {"url": "https://app.example.test/api/profile"},
                {"url": "https://app.example.test/api/orders"},
                {"url": "https://outside.example/api/users"},
                {"url": "http://app.example.test/api/insecure"},
            ]},
        }]}

    def test_generates_live_checks_from_discovered_scope_without_plan(self):
        with (
            patch("hunter350.autonomous_validation._current_assets", return_value=[FakeAsset()]) as scopes,
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors", return_value={
                "status": 204, "allow_origin": "https://hunter350.invalid",
                "allow_credentials": True, "observation": "CORS reflection signal",
            }) as probe,
            patch("hunter350.autonomous_validation.time.sleep"),
        ):
            result = run_autonomous_live_checks(self.program, self.scan, max_checks=2)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["checks_run"], 2)
        self.assertEqual(probe.call_count, 2)
        self.assertGreaterEqual(scopes.call_count, 3)  # initial binding plus per-request recheck
        self.assertEqual(result["results"][0]["method"], "OPTIONS")
        self.assertEqual(result["results"][0]["proof_status"], "NOT_PROVEN")
        self.assertEqual(result["reportable_findings"], 0)

    def test_policy_unclear_or_scanner_only_never_runs_active_check(self):
        for policy in ("Testing within scope is permitted.",
                       "Scanners must be configured to not send more than 5 requests per second."):
            with patch("hunter350.autonomous_validation.probe_cors") as probe:
                result = run_autonomous_live_checks(dict(self.program, policy=policy), self.scan)
            self.assertEqual(result["status"], "BLOCKED_POLICY")
            probe.assert_not_called()

    def test_no_endpoints_means_no_scope_api_or_target_request(self):
        with (
            patch("hunter350.autonomous_validation._current_assets") as scopes,
            patch("hunter350.autonomous_validation.probe_cors") as probe,
        ):
            result = run_autonomous_live_checks(self.program, {"observations": []})
        self.assertEqual(result["status"], "NO_ELIGIBLE_ENDPOINTS")
        scopes.assert_not_called()
        probe.assert_not_called()

    def test_rechecks_scope_before_each_request_and_blocks_removed_asset(self):
        with (
            patch("hunter350.autonomous_validation._current_assets", side_effect=[[FakeAsset()], []]),
            patch("hunter350.autonomous_validation.url_is_in_scope", return_value=True),
            patch("hunter350.autonomous_validation.probe_cors") as probe,
        ):
            result = run_autonomous_live_checks(self.program, self.scan, max_checks=1)
        self.assertEqual(result["results"][0]["status"], "BLOCKED_SCOPE_RECHECK")
        probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
