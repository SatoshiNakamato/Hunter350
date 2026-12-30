"""Tests for fail-closed current program/scope authorization refresh."""
import os
import unittest
from unittest.mock import patch

from hunter350.program_library import ProgramLibraryError
from hunter350.scope import ScopedAsset
from hunter350.scope_guard import ScopeAuthorizationGuard, clear_scope_guard_cache


class ScopeAuthorizationGuardTests(unittest.TestCase):
    def setUp(self):
        clear_scope_guard_cache()
        self.program = {"handle": "sample-program", "policy": "automated testing is permitted", "research_eligible": True}
        self.asset = ScopedAsset(
            identifier="https://example.com/api", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=False,
            instruction="", max_severity="high", scope_reference="scope-a",
            program_handle="sample-program",
        )

    def _patch_allowed(self):
        return (
            patch("hunter350.program_library.fetch_program_details", return_value=self.program),
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"),
        )

    def test_current_program_and_exact_scope_authorize_request(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        patches = self._patch_allowed()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")

    def test_scanner_only_program_policy_blocks_active_scope_guard(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch("hunter350.program_library.fetch_program_details",
                   return_value=dict(self.program, policy="automated scanning only")), \
             patch("hunter350.scope_guard.automation_policy_status",
                   return_value="AUTOMATED_SCANNING_ALLOWED"):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")

    def test_passive_recon_guard_allows_unclear_policy_without_granting_active_testing(self):
        unclear = dict(self.program, policy="Welcome to our bug bounty program.")
        passive_guard = ScopeAuthorizationGuard(
            unclear, self.asset, "https://example.com/api/v1",
            required_permission="PASSIVE_RECON_ALLOWED",
        )
        scanner_guard = ScopeAuthorizationGuard(
            unclear, self.asset, "https://example.com/api/v1",
            required_permission="AUTOMATED_SCANNING_ALLOWED",
        )
        browser_guard = ScopeAuthorizationGuard(
            unclear, self.asset, "https://example.com/api/v1",
            required_permission="BROWSER_AUTOMATION_ALLOWED",
        )
        with (
            patch("hunter350.program_library.fetch_program_details", return_value=unclear),
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.registration.operator_authorization", return_value=None),
        ):
            self.assertTrue(passive_guard(force=True))
            self.assertEqual(passive_guard.reason, "AUTHORIZED")
            self.assertFalse(scanner_guard(force=True))
            self.assertEqual(scanner_guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")
            self.assertFalse(browser_guard(force=True))
            self.assertEqual(browser_guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")

    def test_passive_recon_guard_still_blocks_explicit_manual_only_policy(self):
        manual_only = dict(self.program, policy="manual testing only")
        guard = ScopeAuthorizationGuard(
            manual_only, self.asset, "https://example.com/api/v1",
            required_permission="PASSIVE_RECON_ALLOWED",
        )
        with (
            patch("hunter350.program_library.fetch_program_details", return_value=manual_only),
            patch("hunter350.program_library.fetch_structured_scopes") as scopes,
        ):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")
            scopes.assert_not_called()

    def test_scanner_only_permission_is_explicitly_available_for_recon_guard(self):
        guard = ScopeAuthorizationGuard(
            self.program, self.asset, "https://example.com/api/v1",
            required_permission="AUTOMATED_SCANNING_ALLOWED",
        )
        with (
            patch("hunter350.program_library.fetch_program_details",
                  return_value=dict(self.program, policy="automated scanning only")) as details,
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]) as scopes,
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.scope_guard.automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
        ):
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")
            details.assert_called_once_with("sample-program")
            scopes.assert_called_once_with("sample-program")

    def test_current_policy_change_blocks_scanner_and_browser_even_when_discovery_was_allowed(self):
        for permission in ("AUTOMATED_SCANNING_ALLOWED", "BROWSER_AUTOMATION_ALLOWED"):
            with self.subTest(permission=permission):
                guard = ScopeAuthorizationGuard(
                    dict(self.program, policy="automated testing is permitted"),
                    self.asset, "https://example.com/api/v1",
                    required_permission=permission,
                )
                with (
                    patch("hunter350.program_library.fetch_program_details",
                          return_value=dict(self.program, policy="manual testing only")) as details,
                    patch("hunter350.program_library.fetch_structured_scopes",
                          return_value=[{"id": "scope-a"}]),
                    patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
                ):
                    self.assertFalse(guard(force=True))
                    self.assertEqual(guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")
                    details.assert_called_once_with("sample-program")

    def test_scanner_only_guard_blocks_prohibited_discovered_policy(self):
        guard = ScopeAuthorizationGuard(
            dict(self.program, policy="manual testing only"),
            self.asset, "https://example.com/api/v1",
            required_permission="AUTOMATED_SCANNING_ALLOWED",
        )
        with (
            patch("hunter350.program_library.fetch_program_details",
                  return_value=dict(self.program, policy="manual testing only")) as details,
            patch("hunter350.program_library.fetch_structured_scopes") as scopes,
                    patch("hunter350.registration.operator_authorization", return_value=None),
            patch("hunter350.scope_guard.automation_policy_status",
                  return_value="AUTOMATION_PROHIBITED"),
        ):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")
            details.assert_called_once_with("sample-program")
            scopes.assert_not_called()

    def test_active_and_scanner_guard_caches_do_not_share_permission(self):
        scan_guard = ScopeAuthorizationGuard(
            self.program, self.asset, "https://example.com/api/v1",
            required_permission="AUTOMATED_SCANNING_ALLOWED",
        )
        active_guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with (
            patch("hunter350.program_library.fetch_program_details",
                  return_value=dict(self.program, policy="automated scanning only")) as details,
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.scope_guard.automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
        ):
            self.assertTrue(scan_guard(force=True))
            self.assertFalse(active_guard(force=True))
            self.assertEqual(details.call_count, 2)
            self.assertEqual(active_guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")

    def test_asset_scanner_only_instruction_narrows_broad_program_permission(self):
        asset = ScopedAsset(
            identifier="https://example.com/api", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=False,
            instruction="automated scanning only", max_severity="high",
            scope_reference="scope-a", program_handle="sample-program",
        )
        guard = ScopeAuthorizationGuard(self.program, asset, "https://example.com/api/v1")
        with (
            patch("hunter350.program_library.fetch_program_details",
                  return_value=dict(self.program, policy="automated testing is permitted")),
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=asset),
        ):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_SCOPE_ASSET_BLOCKED")

    def test_browser_guard_rejects_scanner_only_permission(self):
        scanner_only = dict(self.program, policy="automated scanning only")
        guard = ScopeAuthorizationGuard(
            scanner_only, self.asset, "https://example.com/api/v1",
            required_permission="BROWSER_AUTOMATION_ALLOWED",
        )
        with (
            patch("hunter350.program_library.fetch_program_details", return_value=scanner_only) as details,
            patch("hunter350.program_library.fetch_structured_scopes") as scopes,
        ):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")
            details.assert_called_once_with("sample-program")
            scopes.assert_not_called()

    def test_browser_guard_allows_explicit_automation_permission(self):
        guard = ScopeAuthorizationGuard(
            self.program, self.asset, "https://example.com/api/v1",
            required_permission="BROWSER_AUTOMATION_ALLOWED",
        )
        with (
            patch("hunter350.program_library.fetch_program_details", return_value=self.program) as details,
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]) as scopes,
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
        ):
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")
            details.assert_called_once_with("sample-program")
            scopes.assert_called_once_with("sample-program")

    def test_scope_only_guard_checks_current_eligibility_and_scope_not_target_policy(self):
        guard = ScopeAuthorizationGuard(
            dict(self.program, policy="manual testing only"),
            self.asset, "https://example.com/api/v1",
            required_permission="SCOPE_ONLY",
        )
        with (
            patch("hunter350.program_library.fetch_program_details",
                  return_value=dict(self.program, policy="manual testing only")) as details,
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]) as scopes,
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
        ):
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")
            details.assert_called_once_with("sample-program")
            scopes.assert_called_once_with("sample-program")

    def test_browser_automation_blocks_unclear_missing_and_manual_only_policy(self):
        policies = ("", "Welcome to our bug bounty program. Please act responsibly.",
                    "manual testing only", "automated scanning only")
        for policy in policies:
            with self.subTest(policy=policy):
                program = dict(self.program, policy=policy)
                guard = ScopeAuthorizationGuard(
                    program, self.asset, "https://example.com/api/v1",
                    required_permission="BROWSER_AUTOMATION_ALLOWED",
                )
                with (
                    patch("hunter350.program_library.fetch_program_details", return_value=program),
                    patch("hunter350.program_library.fetch_structured_scopes") as scopes,
                    patch("hunter350.registration.operator_authorization", return_value=None),
                ):
                    self.assertFalse(guard(force=True))
                    scopes.assert_not_called()

    def test_scope_only_guard_uses_fresh_eligibility_and_scope_snapshot(self):
        stale = dict(self.program, policy="automated testing is permitted")
        guard = ScopeAuthorizationGuard(
            stale, self.asset, "https://example.com/api/v1",
            required_permission="SCOPE_ONLY",
        )
        current = dict(self.program, policy="manual testing only")
        with (
            patch("hunter350.program_library.fetch_program_details", return_value=current) as details,
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]) as scopes,
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
        ):
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")
            details.assert_called_once_with("sample-program")
            scopes.assert_called_once_with("sample-program")

    def test_account_creation_guard_requires_explicit_signup_permission(self):
        permitted = dict(
            self.program,
            policy="account registration is permitted; two accounts are permitted",
        )
        guard = ScopeAuthorizationGuard(
            permitted, self.asset, "https://example.com/api/v1",
            required_permission="ACCOUNT_CREATION_ALLOWED",
        )
        with (
            patch("hunter350.program_library.fetch_program_details", return_value=permitted),
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
        ):
            self.assertTrue(guard(force=True))

    def test_no_global_environment_toggle_is_needed_for_in_scope_asset(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        patches = self._patch_allowed()
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}, clear=False), \
             patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertTrue(guard(force=True))
            self.assertEqual(guard.reason, "AUTHORIZED")

    def test_policy_revocation_blocks_request(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch("hunter350.program_library.fetch_program_details",
                   return_value=dict(self.program, policy="manual testing only")), \
             patch("hunter350.scope_guard.activity_policy_allows", return_value=False):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_PROGRAM_POLICY_BLOCKED")

    def test_scope_revocation_blocks_request(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch("hunter350.program_library.fetch_program_details", return_value=self.program), \
             patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]), \
             patch("hunter350.scope_guard.scope_asset_from_api", return_value=None), \
             patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"):
            self.assertFalse(guard(force=True))
            self.assertEqual(guard.reason, "CURRENT_SCOPE_ASSET_BLOCKED")

    def test_authorization_refresh_failure_fails_closed(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with patch("hunter350.program_library.fetch_program_details", side_effect=RuntimeError("offline")):
            self.assertFalse(guard(force=True))
            self.assertTrue(guard.reason.startswith("AUTHORIZATION_REFRESH_"))

    def test_manual_library_refresh_failure_exposes_safe_configuration_detail(self):
        guard = ScopeAuthorizationGuard(
            self.program, self.asset, "https://example.com/api/v1",
            required_permission="SCOPE_ONLY",
        )
        with patch("hunter350.program_library.fetch_program_details", return_value=self.program), \
             patch("hunter350.program_library.fetch_structured_scopes",
                   side_effect=ProgramLibraryError("Manual policy or scope file unavailable: check program folder policy and scope files")):
            self.assertFalse(guard(force=True))
            self.assertIn("Manual policy or scope file unavailable", guard.reason)

    def test_transient_authorization_refresh_failure_retries_after_short_cooldown(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with (
            patch("hunter350.scope_guard.time.monotonic", side_effect=[100.0, 106.0]),
            patch("hunter350.program_library.fetch_program_details",
                  side_effect=[RuntimeError("temporary outage"), self.program]) as details,
            patch("hunter350.program_library.fetch_structured_scopes", return_value=[{"id": "scope-a"}]),
            patch("hunter350.scope_guard.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.scope_guard.automation_policy_status", return_value="AUTOMATION_ALLOWED"),
            patch("hunter350.scope_guard.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"),
        ):
            self.assertFalse(guard(force=True))
            self.assertTrue(guard())
            self.assertEqual(guard.reason, "AUTHORIZED")
            self.assertEqual(details.call_count, 2)

    def test_transient_authorization_failure_is_throttled_during_cooldown(self):
        guard = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        with (
            patch("hunter350.scope_guard.time.monotonic", side_effect=[100.0, 102.0]),
            patch("hunter350.program_library.fetch_program_details",
                  side_effect=RuntimeError("temporary outage")) as details,
        ):
            self.assertFalse(guard(force=True))
            self.assertFalse(guard())
            self.assertEqual(details.call_count, 1)

    def test_existing_guard_observes_revocation_refreshed_by_another_guard(self):
        first = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        second = ScopeAuthorizationGuard(self.program, self.asset, "https://example.com/api/v1")
        patches = self._patch_allowed()
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            self.assertTrue(first(force=True))
            self.assertTrue(second())

        with patch("hunter350.program_library.fetch_program_details",
                   return_value=dict(self.program, policy="manual testing only")), \
             patch("hunter350.scope_guard.activity_policy_allows", return_value=False):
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
