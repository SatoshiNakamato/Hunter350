"""Regression tests for program-scoped credentials and fail-closed policy gates."""
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hunter350 import (
    account_access,
    autonomous_validation,
    engine,
    policy,
    validation_engine,
)
from hunter350.research_memory import ResearchMemory


class AccountAccessTests(unittest.TestCase):
    def test_credentials_are_program_scoped_and_must_be_distinct(self):
        names = account_access.credential_env_names("sample-program")
        resource = {names["resource_id"]: "resource-1", names["marker"]: "marker-123456",
                    names["target_template"]: "https://app.example/api/objects/{{resource_id_b}}"}
        with patch.dict(os.environ, {names["account_a"]: "token-a", names["account_b"]: "token-a", **resource}, clear=False):
            status = account_access.account_credentials_status("sample-program")
            self.assertFalse(status["program_scoped_two_account_ready"])
        with patch.dict(os.environ, {names["account_a"]: "token-a", names["account_b"]: "token-b", **resource}, clear=False):
            status = account_access.account_credentials_status("sample-program")
            self.assertTrue(status["program_scoped_two_account_ready"])
            self.assertEqual(account_access.load_program_bearer_tokens("sample-program"), ("token-a", "token-b"))

    def test_program_secret_names_do_not_collide_after_slug_normalization(self):
        left = account_access.credential_env_names("foo-bar")
        right = account_access.credential_env_names("foo_bar")
        self.assertNotEqual(left["account_a"], right["account_a"])
        self.assertNotEqual(left["account_b"], right["account_b"])
        self.assertEqual(left, account_access.credential_env_names("foo-bar"))

    def test_signup_requires_explicit_permission_for_registration_and_multiple_accounts(self):
        self.assertEqual(account_access.signup_permission_status(
            "Account registration is allowed. Multiple test accounts are allowed."),
            "ACCOUNT_CREATION_EXPLICITLY_ALLOWED")
        self.assertEqual(account_access.signup_permission_status(
            "Account registration is allowed. Multiple accounts are not allowed."),
            "ACCOUNT_CREATION_PROHIBITED")
        self.assertEqual(account_access.signup_permission_status(
            "Automated security testing is allowed."),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR")
        self.assertEqual(account_access.signup_permission_status(
            "No account creation. Multiple accounts are not permitted."),
            "ACCOUNT_CREATION_PROHIBITED")
        # Account-use restrictions do not grant permission to create accounts.
        self.assertEqual(account_access.signup_permission_status(
            "Only interact with accounts you own or accounts granted by the program team."),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR")
        self.assertEqual(account_access.signup_permission_status(
            "Only interact with accounts you own or accounts granted by the program team. "
            "This is not permission to create accounts."),
            "ACCOUNT_CREATION_PROHIBITED")

    def test_written_authorization_required_for_more_than_one_account(self):
        policy_text = "register for more than one account with us without written authorization"
        self.assertEqual(
            account_access.signup_permission_status(policy_text),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
        )
        self.assertEqual(
            account_access.signup_permission_status(policy_text, requires_multiple_accounts=True),
            "ACCOUNT_CREATION_PROHIBITED",
        )
        # A generic one-account permission does not authorize the two-account
        # provisioning workflow used for cross-account authorization checks.
        self.assertEqual(
            account_access.signup_permission_status("Account registration is allowed."),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
        )

    def test_conditional_written_authorization_permission_stays_closed(self):
        # Permissions conditioned on written program authorization are not
        # unconditional allowances: no evidence of that authorization is
        # checked here, so every equivalent phrasing must fail closed.
        for policy_text in (
            "Researchers may create multiple accounts only after obtaining written approval.",
            "You may register two accounts if the program approves in writing.",
            "Account registration is allowed. Multiple accounts are permitted with prior written consent.",
            "Multiple accounts are allowed only with written authorization from the program.",
            "Account registration is allowed only with written authorization.",
            "Written authorization is required before researchers may create multiple accounts. Account registration is permitted.",
            "Prior written authorization is required for multiple accounts. Account registration is permitted. Multiple accounts are permitted.",
            "Account registration is permitted. Multiple accounts are permitted. Researchers must obtain written authorization first.",
            "Researchers may create multiple accounts. Written authorization must be obtained before creating them.",
            "Researchers may create multiple accounts with the program's written approval.",
            "Creating multiple accounts requires written authorization from the program.",
        ):
            with self.subTest(policy_text=policy_text):
                self.assertEqual(
                    account_access.signup_permission_status(policy_text, requires_multiple_accounts=True),
                    "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
                )
        # An unconditional allowance elsewhere in the policy is unaffected by
        # an unrelated mention of writing in a different sentence.
        self.assertEqual(
            account_access.signup_permission_status(
                "Account registration is permitted. Researchers may create two separate test accounts. "
                "Questions about the program may be submitted in writing.",
                requires_multiple_accounts=True,
            ),
            "ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
        )
        # Explicitly unconditional phrasing stays open.
        self.assertEqual(
            account_access.signup_permission_status(
                "Account registration is permitted. Multiple accounts are permitted; "
                "written authorization is not required for test accounts, and the program "
                "does not require written authorization for researcher test accounts.",
                requires_multiple_accounts=True,
            ),
            "ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
        )

    def test_liquid_web_policy_snapshot_keeps_account_creation_closed(self):
        # Liquid Web's published wording ("Do not mass create accounts or
        # services.") prohibits mass creation but does not explicitly
        # authorize ordinary account registration. The gate must stay
        # fail-closed (UNCLEAR / limit 0) without misclassifying the
        # wording as a blanket prohibition on every single account.
        policy_path = Path(__file__).resolve().parents[1] / "programs" / "liquid-web" / "policy.md"
        policy_text = policy_path.read_text(encoding="utf-8")
        self.assertIn("Do not mass create accounts or services.", policy_text)
        self.assertEqual(
            account_access.signup_permission_status(policy_text),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
        )
        self.assertEqual(
            account_access.signup_permission_status(policy_text, requires_multiple_accounts=True),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
        )
        self.assertEqual(account_access.account_creation_limit(policy_text), 0)
        self.assertFalse(policy.activity_policy_allows(
            policy_text, activity="account_creation",
        ))
        self.assertFalse(policy.activity_policy_allows(
            policy_text, activity="account_creation_single",
        ))
        # The exact phrase alone grants nothing...
        exact = "Do not mass create accounts or services."
        self.assertEqual(
            account_access.signup_permission_status(exact),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
        )
        self.assertEqual(account_access.account_creation_limit(exact), 0)
        # ...but it is not a blanket single-account prohibition: an
        # explicit single-account permission elsewhere still permits one,
        # while multi-account creation remains unpermitted.
        explicit_single = (
            "Account registration is allowed. "
            "Do not mass create accounts or services."
        )
        self.assertEqual(account_access.account_creation_limit(explicit_single), 1)
        self.assertTrue(policy.activity_policy_allows(
            explicit_single, activity="account_creation_single",
        ))
        self.assertFalse(policy.activity_policy_allows(
            explicit_single, activity="account_creation",
        ))

    def test_explicit_account_creation_prohibition_blocks_registration(self):
        # Keep policy-parser coverage independent of optional operator-supplied
        # program documents, which are intentionally not committed to the repo.
        policy_text = "Account registration is prohibited. Multiple test accounts are not permitted."
        self.assertEqual(
            account_access.signup_permission_status(policy_text),
            "ACCOUNT_CREATION_PROHIBITED",
        )

    def test_signup_accepts_common_explicit_multi_account_phrasings(self):
        for policy_text in (
            "You may create multiple test accounts for testing.",
            "Researchers may register two accounts.",
            "Creating multiple accounts is allowed.",
            "Feel free to create test accounts.",
            "Multiple test accounts may be created and used.",
            "Testers can register several separate accounts.",
        ):
            with self.subTest(policy_text=policy_text):
                self.assertEqual(account_access.signup_permission_status(policy_text),
                                 "ACCOUNT_CREATION_EXPLICITLY_ALLOWED")

    def test_signup_stays_closed_for_ambiguous_or_negative_phrasings(self):
        self.assertEqual(account_access.signup_permission_status(
            "You may not create multiple accounts."),
            "ACCOUNT_CREATION_PROHIBITED")
        self.assertEqual(account_access.signup_permission_status(
            "Please do not register more than one account."),
            "ACCOUNT_CREATION_PROHIBITED")
        self.assertEqual(account_access.signup_permission_status(
            "You may create accounts for personal use."),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR")
        self.assertEqual(account_access.signup_permission_status(
            "Multiple accounts are used internally."),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR")

    def test_account_setup_request_cooldown_is_env_bounded(self):
        from hunter350.autonomous import _account_request_cooldown_hours
        with patch.dict(os.environ, {"HUNTER350_ACCOUNT_REQUEST_COOLDOWN_HOURS": "168"}):
            self.assertEqual(_account_request_cooldown_hours(), 168)
        with patch.dict(os.environ, {"HUNTER350_ACCOUNT_REQUEST_COOLDOWN_HOURS": "0"}):
            self.assertEqual(_account_request_cooldown_hours(), 1)
        with patch.dict(os.environ, {"HUNTER350_ACCOUNT_REQUEST_COOLDOWN_HOURS": "100000"}):
            self.assertEqual(_account_request_cooldown_hours(), 720)

    def test_owner_only_token_does_not_satisfy_two_account_idor(self):
        names = account_access.credential_env_names("sample-program")
        program = {"handle": "sample-program", "policy": "Automated testing is allowed.",
                   "research_eligible": True}
        with patch.dict(os.environ, {names["owner"]: "owner-token"}, clear=False):
            request = account_access.account_request_summary(
                program, [{"class": "idor", "endpoint": "https://app.example/api/object"}])
        self.assertTrue(request["needed"])
        self.assertTrue(request["requires_two_accounts"])

    def test_account_request_only_for_authorization_classes_and_never_contains_tokens(self):
        program = {"handle": "sample-program", "url": "https://hackerone.com/sample-program",
                   "policy": "Automated testing is allowed.", "research_eligible": True}
        tasks = [{"class": "idor", "endpoint": "https://app.example/api/object"}]
        request = account_access.account_request_summary(program, tasks)
        self.assertTrue(request["needed"])
        self.assertEqual(request["origins"], ["app.example"])
        self.assertNotIn("token-value", str(request).lower())
        self.assertFalse(account_access.account_request_summary(
            program, [{"class": "cors", "endpoint": "https://app.example/api"}])["needed"])

    def test_pending_account_request_persists_only_non_secret_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            request = {"program": "sample-program", "origins": ["app.example"],
                       "classes": ["idor"],
                       "secret_names": {"account_a": account_access.credential_env_names("sample-program")["account_a"]},
                       "signup_permission": "ACCOUNT_CREATION_PERMISSION_UNCLEAR"}
            self.assertTrue(memory.account_setup_request_due("sample-program"))
            memory.record_account_setup_request(request)
            restarted = ResearchMemory(path)
            self.assertFalse(restarted.account_setup_request_due("sample-program"))
            serialized = Path(path).read_text()
            self.assertNotIn("token-value", serialized)
            self.assertIn(account_access.credential_env_names("sample-program")["account_a"], serialized)
            restarted.complete_account_setup_request("sample-program")
            self.assertTrue(ResearchMemory(path).account_setup_request_due("sample-program"))


class PolicyGateTests(unittest.TestCase):
    def test_scanner_permission_is_not_promoted_to_automated_testing(self):
        self.assertEqual(
            policy.automation_policy_status("Automated scanning is permitted within scope."),
            "AUTOMATED_SCANNING_ALLOWED",
        )
        self.assertEqual(
            policy.automation_policy_status("Scanners are configured not send more than 1 requests per second."),
            "AUTOMATED_SCANNING_ALLOWED",
        )
        self.assertEqual(
            policy.automation_policy_status("Automated security testing is allowed within scope."),
            "AUTOMATION_ALLOWED",
        )

    def test_passive_only_qualifiers_narrow_broad_permission_to_scanning(self):
        for wording in (
            "Automated security testing is allowed, but passive checks only.",
            "Automated security testing is permitted; no active testing.",
            "Automated security testing is permitted for reconnaissance only.",
        ):
            with self.subTest(wording=wording):
                self.assertEqual(
                    policy.automation_policy_status(wording),
                    "AUTOMATED_SCANNING_ALLOWED",
                )

    def test_exploitation_ban_does_not_block_non_destructive_validation(self):
        policy_text = "Automated security testing is allowed, but no automated exploitation."
        self.assertEqual(policy.automation_policy_status(policy_text), "AUTOMATION_ALLOWED")
        self.assertTrue(policy.activity_policy_allows(
            policy_text, activity="active_validation",
        ))

    def test_explicit_no_active_testing_still_blocks_active_validation(self):
        self.assertFalse(policy.activity_policy_allows(
            "Automated security testing is allowed, but no active testing.",
            activity="active_validation",
        ))

    def test_broad_permission_remains_distinct_from_scanner_only_permission(self):
        self.assertEqual(
            policy.automation_policy_status(
                "Automated scanning is allowed. Automated security testing is permitted."
            ),
            "AUTOMATION_ALLOWED",
        )

    def test_scanner_only_program_cannot_be_upgraded_by_asset_instruction(self):
        self.assertEqual(
            policy.asset_automation_policy_status(
                "Automated security testing is allowed.",
                "Automated scanning is permitted.",
            ),
            "AUTOMATED_SCANNING_ALLOWED",
        )

    def test_current_assets_keeps_scope_inventory_when_policy_is_unclear(self):
        asset = SimpleNamespace(eligible_for_submission=True, eligible_for_bounty=True,
                                instruction="", scope_reference="scope-a")
        with patch.object(autonomous_validation, "fetch_structured_scopes", return_value=[{}]), \
             patch.object(autonomous_validation, "scope_asset_from_api", return_value=asset):
            self.assertEqual(autonomous_validation._current_assets(
                {"handle": "sample-program", "policy": "", "research_eligible": True}), [asset])

    def test_current_assets_keeps_explicitly_authorized_asset(self):
        asset = SimpleNamespace(eligible_for_submission=True, eligible_for_bounty=True,
                                instruction="", scope_reference="scope-a")
        with patch.object(autonomous_validation, "fetch_structured_scopes", return_value=[{}]), \
             patch.object(autonomous_validation, "scope_asset_from_api", return_value=asset):
            self.assertEqual(autonomous_validation._current_assets(
                {"handle": "sample-program", "policy": "allowed", "research_eligible": True}), [asset])

    def test_auth_fixture_dispatch_includes_generic_api_path_templates(self):
        self.assertTrue(autonomous_validation._has_auth_fixture_hint(
            {"class_hints": ["graphql_or_api"]}))
        self.assertTrue(autonomous_validation._has_auth_fixture_hint(
            {"class_hints": ["authorization"]}))
        self.assertFalse(autonomous_validation._has_auth_fixture_hint(
            {"class_hints": ["business_workflow"]}))

    def test_scan_program_blocks_closed_program_before_scope_fetch(self):
        with patch.object(engine, "fetch_structured_scopes") as fetch:
            result = engine.scan_program({"handle": "closed-program",
                                          "policy": "Automated testing is allowed.",
                                          "research_eligible": False})
        self.assertEqual(result["status"], "BLOCKED_PROGRAM_NOT_RESEARCH_ELIGIBLE")
        fetch.assert_not_called()

    def test_task_binding_is_not_blocked_by_generic_asset_policy_label(self):
        asset = SimpleNamespace(eligible_for_submission=True, eligible_for_bounty=True,
                                instruction="", scope_reference="scope-a")
        task = {"program": "sample-program", "endpoint": "https://app.example/api",
                "scope_reference": "scope-a"}
        program = {"handle": "sample-program", "policy": "Automated testing is allowed.",
                   "research_eligible": True}
        with patch.object(validation_engine, "automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch.object(validation_engine, "scope_asset_from_api", return_value=asset), \
             patch.object(validation_engine, "asset_automation_policy_status",
                          return_value="POLICY_PERMISSION_UNCLEAR"), \
             patch.object(validation_engine, "url_is_in_scope", return_value=True):
            self.assertTrue(validation_engine.validate_task_binding(task, program, [{}]))


if __name__ == "__main__":
    unittest.main()
