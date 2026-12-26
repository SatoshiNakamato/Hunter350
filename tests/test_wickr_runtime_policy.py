"""Tests for live enforcement of Wickr's captured HackerOne policy."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import Request

from hunter350.scope import scope_asset_from_api, url_is_in_scope
from hunter350.scope_guard import ScopeAuthorizationGuard, clear_scope_guard_cache
from hunter350.wickr_policy import (
    _LAST_REQUEST,
    WickrPolicyError,
    apply_wickr_request_policy,
    get_wickr_policy_baseline,
    pace_wickr_request,
    wickr_baseline_ready,
    wickr_host_is_denied,
    wickr_test_identity_has_h1_marker,
    wickr_user_agent,
)


class WickrRuntimePolicyTests(unittest.TestCase):
    def setUp(self):
        _LAST_REQUEST.clear()

    def test_baseline_is_historical_and_never_grants_authorization(self):
        baseline = get_wickr_policy_baseline()
        self.assertFalse(baseline["source"]["authoritative_for_live_authorization"])
        self.assertTrue(
            baseline["runtime_enforcement"]["live_policy_and_structured_scope_refresh_required"]
        )
        self.assertEqual(len(baseline["scope_assets"]), 14)

    def test_missing_or_corrupt_baseline_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.json"
            with self.assertRaises(WickrPolicyError):
                get_wickr_policy_baseline(missing)
            with patch("hunter350.wickr_policy._DEFAULT_BASELINE", missing):
                from hunter350 import wickr_policy
                wickr_policy._read_baseline.cache_clear()
                self.assertTrue(wickr_host_is_denied("admin.wickr.com"))
                self.assertFalse(wickr_baseline_ready())
                wickr_policy._read_baseline.cache_clear()
        self.assertTrue(wickr_baseline_ready())

    def test_baseline_rejects_removed_prohibitions_and_scope_mapping_rules(self):
        baseline = get_wickr_policy_baseline()
        baseline["policy"]["post_exploitation"] = "allowed"
        with tempfile.TemporaryDirectory() as directory:
            tampered = Path(directory) / "wickr.json"
            tampered.write_text(json.dumps(baseline), encoding="utf-8")
            with self.assertRaises(WickrPolicyError):
                get_wickr_policy_baseline(tampered)

    def test_explicitly_ineligible_domains_are_loaded_from_baseline(self):
        self.assertTrue(wickr_host_is_denied("www.wickr.com"))
        self.assertTrue(wickr_host_is_denied("support.wickr.com"))
        self.assertFalse(wickr_host_is_denied("admin.wickr.com"))

    def test_scope_check_fails_closed_when_wickr_baseline_is_unavailable(self):
        asset = scope_asset_from_api(
            {"id": "admin-scope", "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "admin.wickr.com",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "reference": "admin-scope",
            }}, "wickr",
        )
        self.assertIsNotNone(asset)
        with patch("hunter350.scope.wickr_baseline_ready", return_value=False):
            self.assertFalse(url_is_in_scope("https://admin.wickr.com/", asset))

    def test_admin_requires_fresh_live_eligible_structured_scope(self):
        clear_scope_guard_cache()
        asset = scope_asset_from_api(
            {"id": "admin-scope", "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "admin.wickr.com",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "reference": "admin-scope",
            }}, "wickr",
        )
        program = {
            "handle": "wickr", "research_eligible": True,
            "policy": "Automated testing is permitted",
        }
        live_row = {
            "id": "admin-scope", "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "admin.wickr.com",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "reference": "admin-scope",
            },
        }
        guard = ScopeAuthorizationGuard(
            {"handle": "wickr", "research_eligible": True},
            asset, "https://admin.wickr.com/",
        )
        with patch("hunter350.hackerone.fetch_program_details", return_value=program), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[live_row]):
            self.assertTrue(guard(force=True))
        clear_scope_guard_cache()

        guard = ScopeAuthorizationGuard(
            {"handle": "wickr", "research_eligible": True},
            asset, "https://admin.wickr.com/",
        )
        ineligible_row = {
            "id": "admin-scope", "attributes": {
                **live_row["attributes"], "eligible_for_submission": False,
            },
        }
        with patch("hunter350.hackerone.fetch_program_details", return_value=program), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[ineligible_row]):
            self.assertFalse(guard(force=True))
        clear_scope_guard_cache()

    def test_scope_guard_checks_baseline_before_live_hackerone_refresh(self):
        from hunter350 import wickr_policy

        clear_scope_guard_cache()
        asset = scope_asset_from_api(
            {"id": "admin-scope", "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "admin.wickr.com",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "reference": "admin-scope",
            }}, "wickr",
        )
        guard = ScopeAuthorizationGuard(
            {"handle": "wickr", "research_eligible": True},
            asset, "https://admin.wickr.com/",
        )
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.json"
            with patch("hunter350.wickr_policy._DEFAULT_BASELINE", missing):
                wickr_policy._read_baseline.cache_clear()
                with patch("hunter350.hackerone.fetch_program_details") as fetch:
                    self.assertFalse(guard(force=True))
                    fetch.assert_not_called()
                self.assertEqual(guard.reason, "WICKR_POLICY_BASELINE_UNAVAILABLE")
                wickr_policy._read_baseline.cache_clear()
        clear_scope_guard_cache()

    def test_required_hackerone_username_builds_exact_user_agent(self):
        with patch.dict(os.environ, {"HUNTER350_HACKERONE_USERNAME": "Researcher_1"}):
            self.assertEqual(wickr_user_agent(), "wickrvrpresearcher_Researcher_1")
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(WickrPolicyError):
                wickr_user_agent()

    def test_http_request_policy_overrides_generic_user_agent(self):
        request = Request(
            "https://admin.wickr.com/",
            headers={"User-agent": "Hunter350/generic"},
        )
        with patch.dict(os.environ, {"HUNTER350_HACKERONE_USERNAME": "Researcher_1"}), \
             patch("hunter350.wickr_policy.pace_wickr_request"):
            apply_wickr_request_policy(request)
        self.assertEqual(
            request.get_header("User-agent"),
            "wickrvrpresearcher_Researcher_1",
        )

    def test_wickr_pacing_enforces_at_least_two_tenths_between_requests(self):
        with patch("hunter350.wickr_policy.time.monotonic",
                   side_effect=[10.0, 10.0, 10.1, 10.2]), \
             patch("hunter350.wickr_policy.time.sleep") as sleep:
            pace_wickr_request("admin.wickr.com")
            pace_wickr_request("admin.wickr.com")
        sleep.assert_called_once()
        self.assertAlmostEqual(sleep.call_args.args[0], 0.1, places=6)

    def test_non_wickr_hosts_are_not_subject_to_wickr_transport_policy(self):
        with patch("hunter350.wickr_policy.time.sleep") as sleep:
            pace_wickr_request("example.com")
        sleep.assert_not_called()

    def test_wickr_test_identity_must_begin_or_end_with_h1(self):
        self.assertTrue(wickr_test_identity_has_h1_marker("H1research@example.test", email=True))
        self.assertTrue(wickr_test_identity_has_h1_marker("researchH1@example.test", email=True))
        self.assertFalse(wickr_test_identity_has_h1_marker("research@example.test", email=True))
        self.assertTrue(wickr_test_identity_has_h1_marker("H1-device-name"))
        self.assertFalse(wickr_test_identity_has_h1_marker("device-name"))


if __name__ == "__main__":
    unittest.main()
