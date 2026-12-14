"""Tests for fail-closed current program/scope authorization refresh."""
import os
import unittest
from unittest.mock import patch

from hunter350.scope import ScopedAsset, scope_asset_from_api
from hunter350.scope_guard import ScopeAuthorizationGuard, clear_scope_guard_cache


class ScopeAuthorizationGuardTests(unittest.TestCase):
    def setUp(self):
        clear_scope_guard_cache()
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.program = {"handle": "sample-program", "policy": "allowed", "research_eligible": True}
        self.asset = ScopedAsset(
            identifier="https://example.com/api", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=False,
            instruction="", max_severity="high", scope_reference="scope-a",
            program_handle="sample-program",
        )

    def _patch_allowed(self):
        return (
            patch("hunter350.hackerone.fetch_program_details", return_value=self.program),
            patch("hunter350.hackerone.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"),
        )

    def test_public_ip_asset_is_reauthorized_against_current_scope(self):
        raw_scope = {"id": "ip-scope", "attributes": {
            "asset_type": "IP_ADDRESS", "asset_identifier": "8.8.8.8",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "max_severity": "high", "reference": "ip-scope-ref",
        }}
        asset = scope_asset_from_api(raw_scope, "sample-program")
        self.assertIsNotNone(asset)
        guard = ScopeAuthorizationGuard(self.program, asset, "https://8.8.8.8/")
        with (
            patch("hunter350.hackerone.fetch_program_details", return_value=self.program),
            patch("hunter350.hackerone.fetch_structured_scopes", return_value=[raw_scope]),
            patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"),
        ):
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")

    def test_public_ip_scope_guard_rejects_nonstandard_port(self):
        raw_scope = {"id": "ip-scope", "attributes": {
            "asset_type": "IP_ADDRESS", "asset_identifier": "8.8.8.8",
            "eligible_for_submission": True, "eligible_for_bounty": True,
            "instruction": "", "max_severity": "high", "reference": "ip-scope-ref",
        }}
        asset = scope_asset_from_api(raw_scope, "sample-program")
        guard = ScopeAuthorizationGuard(self.program, asset, "https://8.8.8.8:8443/")
        with (
            patch("hunter350.hackerone.fetch_program_details", return_value=self.program),
            patch("hunter350.hackerone.fetch_structured_scopes", return_value=[raw_scope]),
            patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"),
        ):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_SCOPE_ASSET_BLOCKED")

    def test_current_program_and_exact_scope_authorize_request(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        patches = self._patch_allowed()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")

    def test_scanner_only_program_and_asset_policy_authorize_scanning(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with (
            patch("hunter350.hackerone.fetch_program_details",
                  return_value=dict(self.program, policy="automated scanning only")),
            patch("hunter350.hackerone.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.scope_guard.automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
        ):
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")

    def test_scanner_only_program_still_rejects_blocked_asset_instruction(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with (
            patch("hunter350.hackerone.fetch_program_details",
                  return_value=dict(self.program, policy="automated scanning only")),
            patch("hunter350.hackerone.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.scope_guard.automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status",
                  return_value="AUTOMATION_BLOCKED"),
        ):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_SCOPE_ASSET_BLOCKED")

    def test_global_approval_revocation_is_checked_even_with_cached_scope(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        patches = self._patch_allowed()
        with patches[0] as details, patches[1], patches[2], patches[3], patches[4]:
            self.assertTrue(guard(force=True))
            details.assert_called_once()
            with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}):
                self.assertFalse(guard())
            self.assertEqual(guard.reason, "GLOBAL_AUTOMATION_APPROVAL_DISABLED")
            details.assert_called_once()

    def test_global_automation_approval_disabled_blocks_refresh(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.hackerone.fetch_program_details") as details:
            self.assertFalse(guard(force=True))
            details.assert_not_called()
            self.assertEqual(guard.reason, "GLOBAL_AUTOMATION_APPROVAL_DISABLED")

    def test_policy_revocation_blocks_request(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch("hunter350.hackerone.fetch_program_details",
                   return_value=dict(self.program, policy="manual only")), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_BLOCKED"):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")

    def test_scope_revocation_blocks_request(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch("hunter350.hackerone.fetch_program_details", return_value=self.program), \
             patch("hunter350.hackerone.fetch_structured_scopes", return_value=[{"id": "scope-a"}]), \
             patch("hunter350.scope_guard.scope_asset_from_api", return_value=None), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_SCOPE_ASSET_BLOCKED")

    def test_authorization_refresh_failure_fails_closed(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch("hunter350.hackerone.fetch_program_details", side_effect=RuntimeError("offline")):
            self.assertFalse(guard(force=True))
            self.assertTrue(guard.reason.startswith("AUTHORIZATION_REFRESH_"))

    def test_existing_guard_observes_revocation_refreshed_by_another_guard(self):
        first = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        second = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        patches = self._patch_allowed()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertTrue(first(force=True))
            self.assertTrue(second())

        with patch("hunter350.hackerone.fetch_program_details",
                   return_value=dict(self.program, policy="manual only")), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_BLOCKED"):
            self.assertFalse(second(force=True))
        self.assertFalse(first())
        self.assertEqual(first.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")

    def test_repeated_requests_use_five_second_refresh_cache(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        patches = self._patch_allowed()
        with patches[0] as details, patches[1], patches[2], patches[3], patches[4]:
            self.assertTrue(guard(force=True))
            self.assertTrue(guard())
            details.assert_called_once()


if __name__ == "__main__":
    unittest.main()
