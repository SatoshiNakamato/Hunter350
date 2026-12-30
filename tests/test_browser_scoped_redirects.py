"""Regression tests for exact-scope browser redirect routing."""
import socket
import unittest
from unittest.mock import patch

from hunter350.browser import _browser_asset_for_url, _browser_pinned_hosts
from hunter350.scope import ScopedAsset


class BrowserScopedRedirectTests(unittest.TestCase):
    def setUp(self):
        self.program = {"handle": "wickr", "research_eligible": True}
        self.admin = ScopedAsset(
            identifier="admin.wickr.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical", scope_reference="wickr-admin",
            program_handle="wickr",
        )
        self.www = ScopedAsset(
            identifier="www.wickr.com", asset_type="DOMAIN",
            eligible_for_submission=True, eligible_for_bounty=False,
            instruction="", max_severity="critical", scope_reference="wickr-www",
            program_handle="wickr",
        )
        self.support = ScopedAsset(
            identifier="support.wickr.com", asset_type="DOMAIN",
            eligible_for_submission=False, eligible_for_bounty=False,
            instruction="out of scope", max_severity="none", scope_reference="wickr-support",
            program_handle="wickr",
        )
        self.wildcard = ScopedAsset(
            identifier="*.wickr.com", asset_type="WILDCARD",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical", scope_reference="wickr-wildcard",
            program_handle="wickr",
        )

    def test_only_explicit_authorized_exact_hosts_are_pinned(self):
        rows = [(2, 1, 6, "", ("8.8.8.8", 443))]
        with (
            patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True),
            patch("hunter350.browser.socket.getaddrinfo", return_value=rows) as resolve,
        ):
            pinned, failed = _browser_pinned_hosts(
                self.program,
                [self.admin, self.www, self.support, self.wildcard],
                {"admin.wickr.com", "www.wickr.com"},
            )
        self.assertEqual(pinned, {"admin.wickr.com": "8.8.8.8", "www.wickr.com": "8.8.8.8"})
        self.assertEqual(failed, [])
        self.assertEqual(resolve.call_count, 2)
        self.assertEqual({call.args[0] for call in resolve.call_args_list}, {
            "admin.wickr.com", "www.wickr.com",
        })

    def test_failed_required_seed_host_is_reported(self):
        with (
            patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True),
            patch("hunter350.browser.socket.getaddrinfo", side_effect=OSError("DNS unavailable")),
        ):
            pinned, failed = _browser_pinned_hosts(
                self.program, [self.admin, self.www], {"admin.wickr.com"},
            )
        self.assertEqual(pinned, {})
        self.assertEqual(failed, ["admin.wickr.com"])

    def test_exact_observed_seed_host_can_be_pinned_under_wildcard_scope(self):
        rows = [(2, 1, 6, "", ("8.8.4.4", 443))]
        with (
            patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True),
            patch("hunter350.browser.socket.getaddrinfo", return_value=rows) as resolve,
        ):
            pinned, failed = _browser_pinned_hosts(
                self.program, [self.wildcard], {"api.wickr.com"},
            )
        self.assertEqual(pinned, {"api.wickr.com": "8.8.4.4"})
        self.assertEqual(failed, [])
        resolve.assert_called_once_with("api.wickr.com", 443, type=socket.SOCK_STREAM)

    def test_wildcard_does_not_pin_its_apex_or_enumerate_unobserved_hosts(self):
        with (
            patch("hunter350.browser.ScopeAuthorizationGuard", return_value=lambda: True),
            patch("hunter350.browser.socket.getaddrinfo") as resolve,
        ):
            pinned, failed = _browser_pinned_hosts(
                self.program, [self.wildcard], {"wickr.com"},
            )
        self.assertEqual(pinned, {})
        self.assertEqual(failed, [])
        resolve.assert_not_called()

    def test_request_must_match_an_explicit_exact_scope_asset(self):
        self.assertIs(_browser_asset_for_url("https://admin.wickr.com/", [self.admin]), self.admin)
        self.assertIs(_browser_asset_for_url("https://www.wickr.com/", [self.admin]), None)
        self.assertIs(_browser_asset_for_url("https://support.wickr.com/", [self.support]), None)
        self.assertIs(_browser_asset_for_url("https://evil.wickr.com/", [self.wildcard]), self.wildcard)

    def test_most_specific_url_asset_wins_over_domain_asset(self):
        url_asset = ScopedAsset(
            identifier="https://admin.wickr.com/api", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="wickr-api",
            program_handle="wickr",
        )
        self.assertIs(
            _browser_asset_for_url("https://admin.wickr.com/api/v1", [self.admin, url_asset]),
            url_asset,
        )


if __name__ == "__main__":
    unittest.main()
