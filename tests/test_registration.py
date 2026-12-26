"""Tests for registration discovery and fail-closed provisioning."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import account_access, autonomous_validation
from hunter350.registration import (
    ExplicitRestJsonAdapter,
    RegistrationBlocked,
    RegistrationResult,
    _program_env_handle,
    discover_browser_form_metadata,
    discover_registration_workflows,
    provision_configured_program_accounts,
    registration_capability_summary,
    signup_permission_with_attestation,
)

SAMPLE_PREFIX = _program_env_handle("sample-program")


class ProgramScopedValidatorHandoffTests(unittest.TestCase):
    def test_live_auth_plan_uses_program_scoped_tokens_not_global_fallback(self):
        names = account_access.credential_env_names("sample-program")
        env = {
            names["account_a"]: "program-token-a",
            names["account_b"]: "program-token-b",
            names["resource_id"]: "synthetic-object-1",
            names["marker"]: "marker-123456",
            names["target_template"]: "https://app.example/api/items/{{resource_id_b}}",
        }
        endpoint = {"url": "https://app.example/api/items/{id}",
                    "scope_reference": "scope-1"}
        program = {"handle": "sample-program", "url": "https://hackerone.com/sample-program"}
        with patch.dict(os.environ, env, clear=False):
            with patch("hunter350.validation.run_validation_plan_data") as run_plan:
                result = autonomous_validation._run_owned_auth_fixture(program, endpoint)
        self.assertEqual(result["status"], "CROSS_ACCOUNT_FIXTURE_PROCESSED")
        plan = run_plan.call_args.args[0]
        self.assertEqual(plan["account_a_token_env"], names["account_a"])
        self.assertEqual(plan["account_b_token_env"], names["account_b"])
        self.assertEqual(run_plan.call_args.kwargs["token_a_override"], "program-token-a")
        self.assertEqual(run_plan.call_args.kwargs["token_b_override"], "program-token-b")


class RegistrationDiscoveryTests(unittest.TestCase):
    def test_html_discovery_finds_form_without_submitting(self):
        html = '<form action="/users" method="post"><input name="email"><input name="password" type="password"></form>'
        rows = discover_registration_workflows("html", page_url="https://app.example/signup", html=html)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].action_url, "https://app.example/users")
        self.assertEqual(rows[0].method, "POST")
        self.assertIn("discovery_only", rows[0].notes)

    def test_html_discovery_rejects_cross_origin_action(self):
        html = '<form action="https://other.example/register" method="post"><input name="email"><input name="password"></form>'
        rows = discover_registration_workflows("html", page_url="https://app.example/signup", html=html)
        self.assertEqual(rows[0].action_url, "")
        self.assertIn("cross_origin_action_blocked", rows[0].notes)

    def test_html_discovery_flags_verification_fields(self):
        html = '<form action="/signup" method="post"><input name="email"><input name="otp"></form>'
        rows = discover_registration_workflows("html", page_url="https://app.example/", html=html)
        self.assertTrue(rows[0].requires_verification)

    def test_html_discovery_rejects_non_https_page(self):
        self.assertEqual(discover_registration_workflows(
            "html", page_url="http://app.example/", html="<form><input name='email'></form>"), [])

    def test_openapi_discovery_only_reports_post_registration_operations(self):
        doc = {"paths": {"/api/register": {"post": {"summary": "Create account"}},
                         "/api/profile": {"get": {"summary": "Profile"}}}}
        rows = discover_registration_workflows("openapi", document=doc, base_url="https://app.example")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].action_url, "https://app.example/api/register")

    def test_oauth_discovery_does_not_claim_account_creation(self):
        rows = discover_registration_workflows("oauth", metadata={"issuer": "https://id.example"})
        self.assertEqual(rows[0].kind, "oauth_oidc")
        self.assertIn("does_not_create_accounts", rows[0].notes)

    def test_unknown_adapter_is_empty(self):
        self.assertEqual(discover_registration_workflows("unknown"), [])

    def test_summary_does_not_claim_automatic_signup(self):
        rows = discover_registration_workflows("html", page_url="https://app.example/", html="<form><input name='email'></form>")
        summary = registration_capability_summary(rows)
        self.assertFalse(summary["automatic_registration_available"])
        self.assertFalse(summary["discovery_submits_forms"])

    def test_browser_form_metadata_is_sanitized_and_never_submits(self):
        rows = discover_browser_form_metadata("https://app.example/signup", [
            {"action": "/register", "method": "POST", "fields": [{"name": "email"}, {"name": "password"}]},
            {"action": "https://other.example/register", "method": "POST", "fields": [{"name": "email"}]},
        ])
        self.assertEqual(rows[0]["status"], "DISCOVERED_REVIEW_REQUIRED")
        self.assertEqual(rows[0]["submissions"], 0)
        self.assertEqual(rows[1]["status"], "BLOCKED_CROSS_ORIGIN")
        self.assertEqual(rows[1]["action_url"], "")


class ExplicitRestProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.adapter = ExplicitRestJsonAdapter()
        self.endpoint = "https://app.example/api/register"

    def _call(self, **overrides):
        args = {"program_handle": "sample-program", "account_label": "A",
                "endpoint": self.endpoint, "policy_status": "AUTOMATION_ALLOWED",
                "signup_permission": "ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
                "multiple_accounts_allowed": True, "consent": True,
                "scope_check": lambda url: url == self.endpoint}
        args.update(overrides)
        return self.adapter.provision(**args)


    def test_blocks_without_program_policy(self):
        with self.assertRaises(RegistrationBlocked):
            self._call(policy_status="POLICY_PERMISSION_UNCLEAR")

    def test_blocks_when_signup_permission_unclear(self):
        with self.assertRaises(RegistrationBlocked):
            self._call(signup_permission="ACCOUNT_CREATION_PERMISSION_UNCLEAR")

    def test_blocks_without_multiple_account_permission(self):
        with self.assertRaises(RegistrationBlocked):
            self._call(multiple_accounts_allowed=False)

    def test_blocks_without_researcher_consent(self):
        with self.assertRaises(RegistrationBlocked):
            self._call(consent=False)

    def test_blocks_out_of_scope_endpoint_before_network(self):
        with self.assertRaises(RegistrationBlocked):
            self._call(scope_check=lambda url: False)

    def test_blocks_http_and_redirect_like_endpoint(self):
        with self.assertRaises(RegistrationBlocked):
            self._call(endpoint="http://app.example/register")

    def test_blocks_until_program_opt_in_enabled(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(f"H350_REG_{SAMPLE_PREFIX}_ENABLED", None)
            with self.assertRaises(RegistrationBlocked):
                self._call()

    def test_blocks_missing_or_invalid_field_map(self):
        env = {f"H350_REG_{SAMPLE_PREFIX}_ENABLED": "true",
               f"H350_REG_{SAMPLE_PREFIX}_A_CONFIRMED": "true",
               f"H350_REG_{SAMPLE_PREFIX}_A_FIELDS_JSON": "not-json"}
        with patch.dict(os.environ, env, clear=False):
            with self.assertRaises(RegistrationBlocked):
                self._call()

    def test_registration_env_prefix_is_collision_resistant(self):
        self.assertNotEqual(_program_env_handle("foo-bar"), _program_env_handle("foo_bar"))
        self.assertEqual(_program_env_handle("foo-bar"), _program_env_handle("foo-bar"))

    def test_field_map_only_accepts_secret_env_references_or_generated_password(self):
        env = {f"H350_REG_{SAMPLE_PREFIX}_ENABLED": "true",
               f"H350_REG_{SAMPLE_PREFIX}_A_CONFIRMED": "true",
               f"H350_REG_{SAMPLE_PREFIX}_B_CONFIRMED": "true",
               f"H350_REG_{SAMPLE_PREFIX}_A_FIELDS_JSON": json.dumps({"email": f"$ENV:H350_REG_{SAMPLE_PREFIX}_A_EMAIL",
                                                                       "nickname": "literal-value"}),
               f"H350_REG_{SAMPLE_PREFIX}_B_FIELDS_JSON": json.dumps({"email": f"$ENV:H350_REG_{SAMPLE_PREFIX}_B_EMAIL"}),
               f"H350_REG_{SAMPLE_PREFIX}_A_EMAIL": "a@example.com",
               f"H350_REG_{SAMPLE_PREFIX}_B_EMAIL": "b@example.com"}
        with patch.dict(os.environ, env, clear=False):
            with self.assertRaises(RegistrationBlocked):
                self._call()

    def test_explicit_rest_registration_returns_token_ephemerally(self):
        response = {"access_token": "secret-token-value", "user_id": "account-123"}
        with patch("hunter350.registration.safe_https_opener") as opener:
            class FakeResponse:
                status = 201
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self, size): return json.dumps(response).encode()
            opener.return_value.open.return_value = FakeResponse()
            env = {f"H350_REG_{SAMPLE_PREFIX}_ENABLED": "true",
                   f"H350_REG_{SAMPLE_PREFIX}_A_CONFIRMED": "true",
                   f"H350_REG_{SAMPLE_PREFIX}_B_CONFIRMED": "true",
                   f"H350_REG_{SAMPLE_PREFIX}_A_FIELDS_JSON": json.dumps({
                       "email": f"$ENV:H350_REG_{SAMPLE_PREFIX}_A_EMAIL",
                       "password": "$GENERATE:PASSWORD"}),
                   f"H350_REG_{SAMPLE_PREFIX}_B_FIELDS_JSON": json.dumps({
                       "email": f"$ENV:H350_REG_{SAMPLE_PREFIX}_B_EMAIL",
                       "password": "$GENERATE:PASSWORD"}),
                   f"H350_REG_{SAMPLE_PREFIX}_A_EMAIL": "researcher+a@example.com",
                   f"H350_REG_{SAMPLE_PREFIX}_B_EMAIL": "researcher+b@example.com",
                  }
            with patch.dict(os.environ, env, clear=False):
                result = self._call()
        self.assertEqual(result.status, "CREATED_EPHEMERAL")
        self.assertEqual(result.token, "secret-token-value")
        self.assertNotIn("secret-token-value", repr(result))
        request = opener.return_value.open.call_args.args[0]
        sent_payload = json.loads(request.data.decode("utf-8"))
        self.assertGreaterEqual(len(sent_payload["password"]), 32)
        self.assertNotIn("test-password", sent_payload["password"])

    def test_default_account_fields_are_generated_without_manual_account_maps(self):
        env = {f"H350_REG_{SAMPLE_PREFIX}_ENABLED": "true"}
        with patch("hunter350.registration.safe_https_opener") as opener:
            class FakeResponse:
                status = 201
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self, size): return json.dumps({"access_token": "generated-token"}).encode()
            opener.return_value.open.return_value = FakeResponse()
            with patch.dict(os.environ, env, clear=False):
                os.environ.pop(f"H350_REG_{SAMPLE_PREFIX}_A_CONFIRMED", None)
                os.environ.pop(f"H350_REG_{SAMPLE_PREFIX}_B_CONFIRMED", None)
                os.environ.pop(f"H350_REG_{SAMPLE_PREFIX}_A_FIELDS_JSON", None)
                os.environ.pop(f"H350_REG_{SAMPLE_PREFIX}_B_FIELDS_JSON", None)
                result = self._call()
        self.assertEqual(result.status, "CREATED_EPHEMERAL")
        payload = json.loads(opener.return_value.open.call_args.args[0].data.decode())
        self.assertTrue(payload["username"].startswith("h350-a-"))
        self.assertGreaterEqual(len(payload["password"]), 32)

    def test_wickr_generated_username_uses_h1_prefix(self):
        prefix = _program_env_handle("wickr")
        env = {f"H350_REG_{prefix}_ENABLED": "true"}
        endpoint = "https://admin.wickr.com/api/register"
        with patch("hunter350.registration.safe_https_opener") as opener:
            class FakeResponse:
                status = 201
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self, size): return json.dumps({"access_token": "generated-token"}).encode()
            opener.return_value.open.return_value = FakeResponse()
            with patch.dict(os.environ, env, clear=False):
                result = self._call(
                    program_handle="wickr", endpoint=endpoint,
                    scope_check=lambda url: url == endpoint,
                )
        self.assertEqual(result.status, "CREATED_EPHEMERAL")
        payload = json.loads(opener.return_value.open.call_args.args[0].data.decode())
        self.assertTrue(payload["username"].startswith("H1-"))

    def test_wickr_rejects_email_without_h1_marker_before_network(self):
        prefix = _program_env_handle("wickr")
        endpoint = "https://admin.wickr.com/api/register"
        env = {
            f"H350_REG_{prefix}_ENABLED": "true",
            f"H350_REG_{prefix}_A_CONFIRMED": "true",
            f"H350_REG_{prefix}_A_FIELDS_JSON": json.dumps({
                "email": f"$ENV:H350_REG_{prefix}_A_EMAIL",
                "password": "$GENERATE:PASSWORD",
            }),
            f"H350_REG_{prefix}_B_FIELDS_JSON": json.dumps({
                "email": f"$ENV:H350_REG_{prefix}_B_EMAIL",
                "password": "$GENERATE:PASSWORD",
            }),
            f"H350_REG_{prefix}_A_EMAIL": "researcher@example.test",
            f"H350_REG_{prefix}_B_EMAIL": "H1other@example.test",
        }
        with patch("hunter350.registration.safe_https_opener") as opener, \
             patch.dict(os.environ, env, clear=False):
            with self.assertRaisesRegex(RegistrationBlocked, "must begin or end with H1"):
                self._call(
                    program_handle="wickr", endpoint=endpoint,
                    scope_check=lambda url: url == endpoint,
                )
        opener.assert_not_called()

    def test_unique_usernames_and_passwords_can_be_generated_without_email(self):
        env = {
            f"H350_REG_{SAMPLE_PREFIX}_ENABLED": "true",
            f"H350_REG_{SAMPLE_PREFIX}_A_CONFIRMED": "true",
            f"H350_REG_{SAMPLE_PREFIX}_B_CONFIRMED": "true",
            f"H350_REG_{SAMPLE_PREFIX}_A_FIELDS_JSON": json.dumps({
                "username": "$GENERATE:USERNAME",
                "password": "$GENERATE:PASSWORD",
            }),
            f"H350_REG_{SAMPLE_PREFIX}_B_FIELDS_JSON": json.dumps({
                "username": "$GENERATE:USERNAME",
                "password": "$GENERATE:PASSWORD",
            }),
        }
        with patch("hunter350.registration.safe_https_opener") as opener:
            class FakeResponse:
                status = 201
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self, size): return json.dumps({"access_token": "token"}).encode()
            opener.return_value.open.return_value = FakeResponse()
            with patch.dict(os.environ, env, clear=False):
                result = self._call()
        self.assertEqual(result.status, "CREATED_EPHEMERAL")
        payload = json.loads(opener.return_value.open.call_args.args[0].data.decode())
        self.assertTrue(payload["username"].startswith("h350-a-"))
        self.assertGreaterEqual(len(payload["password"]), 32)

    def test_field_map_cannot_reference_another_program_or_account_secret(self):
        env = {
            f"H350_REG_{SAMPLE_PREFIX}_ENABLED": "true",
            f"H350_REG_{SAMPLE_PREFIX}_A_CONFIRMED": "true",
            f"H350_REG_{SAMPLE_PREFIX}_B_CONFIRMED": "true",
            f"H350_REG_{SAMPLE_PREFIX}_A_FIELDS_JSON": json.dumps({
                "email": "$ENV:H350_REG_OTHER_PROGRAM_A_EMAIL",
                "password": "$GENERATE:PASSWORD",
            }),
            f"H350_REG_{SAMPLE_PREFIX}_B_FIELDS_JSON": json.dumps({
                "email": f"$ENV:H350_REG_{SAMPLE_PREFIX}_B_EMAIL",
                "password": "$GENERATE:PASSWORD",
            }),
            "H350_REG_OTHER_PROGRAM_A_EMAIL": "other@example.com",
            f"H350_REG_{SAMPLE_PREFIX}_B_EMAIL": "b@example.com",
        }
        with patch.dict(os.environ, env, clear=False):
            with self.assertRaises(RegistrationBlocked):
                self._call()

    def test_submission_eligible_non_bounty_asset_is_registration_eligible(self):
        from hunter350.registration import _eligible_registration_assets
        from hunter350.scope import ScopedAsset
        asset = ScopedAsset(
            identifier="https://app.example/api/register",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="critical",
            scope_reference="vdp-scope",
            program_handle="sample-program",
        )
        policy = "automated testing allowed; account registration is permitted; two accounts are permitted"
        with patch("hunter350.hackerone.fetch_structured_scopes", return_value=[{"scope": "raw"}]), \
             patch("hunter350.scope.scope_asset_from_api", return_value=asset), \
             patch("hunter350.policy.asset_automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.scope.url_is_in_scope", return_value=True):
            assets = _eligible_registration_assets("sample-program", policy, self.endpoint)
        self.assertEqual(assets, [asset])

    def test_verification_required_is_not_bypassed(self):
        # Exercise response handling without making a network request.
        response = {"verification_required": True}
        with patch("hunter350.registration.safe_https_opener") as opener:
            class FakeResponse:
                status = 202
                def __enter__(self): return self
                def __exit__(self, *args): return False
                def read(self, size): return json.dumps(response).encode()
            opener.return_value.open.return_value = FakeResponse()
            env = {f"H350_REG_{SAMPLE_PREFIX}_ENABLED": "true",
                   f"H350_REG_{SAMPLE_PREFIX}_A_CONFIRMED": "true",
                   f"H350_REG_{SAMPLE_PREFIX}_B_CONFIRMED": "true",
                   f"H350_REG_{SAMPLE_PREFIX}_A_FIELDS_JSON": json.dumps({
                       "email": f"$ENV:H350_REG_{SAMPLE_PREFIX}_A_EMAIL",
                       "password": f"$ENV:H350_REG_{SAMPLE_PREFIX}_A_PASSWORD"}),
                   f"H350_REG_{SAMPLE_PREFIX}_B_FIELDS_JSON": json.dumps({
                       "email": f"$ENV:H350_REG_{SAMPLE_PREFIX}_B_EMAIL",
                       "password": f"$ENV:H350_REG_{SAMPLE_PREFIX}_B_PASSWORD"}),
                   f"H350_REG_{SAMPLE_PREFIX}_A_EMAIL": "researcher+a@example.com",
                   f"H350_REG_{SAMPLE_PREFIX}_B_EMAIL": "researcher+b@example.com",
                   f"H350_REG_{SAMPLE_PREFIX}_A_PASSWORD": "test-password-a",
                   f"H350_REG_{SAMPLE_PREFIX}_B_PASSWORD": "test-password-b"}
            with patch.dict(os.environ, env, clear=False):
                result = self._call()
        self.assertEqual(result.status, "VERIFICATION_REQUIRED")
        self.assertTrue(result.verification_required)
        self.assertFalse(result.token)

    def test_registration_token_is_not_in_result_repr(self):
        result = RegistrationResult("CREATED_EPHEMERAL", "test", "A", token="secret-token")
        self.assertNotIn("secret-token", repr(result))


class SignupAttestationTests(unittest.TestCase):
    NOTE = "triage confirmed test accounts 2026-12-20"

    def test_program_owned_account_rule_allows_bounded_researcher_accounts(self):
        policy = "Only interact with accounts you own or granted by the program team."
        self.assertEqual(
            account_access.signup_permission_status(policy),
            "ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
        )

    def test_explicit_account_prohibition_overrides_owned_account_rule(self):
        policy = (
            "Only interact with accounts you own or granted by the program team. "
            "Multiple accounts are not allowed."
        )
        self.assertEqual(
            account_access.signup_permission_status(policy),
            "ACCOUNT_CREATION_PROHIBITED",
        )

    def test_attestation_never_resolves_unclear_program_policy(self):
        unclear = "we have not decided whether test accounts are acceptable"
        self.assertEqual(
            signup_permission_with_attestation(unclear, self.NOTE),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
        )
        # Even a long operator note cannot replace published permission.
        self.assertEqual(
            signup_permission_with_attestation(unclear, "ok"),
            "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
        )
        # A published prohibition always wins, attestation or not.
        prohibited = "multiple accounts are not allowed"
        self.assertEqual(
            signup_permission_with_attestation(prohibited, self.NOTE),
            "ACCOUNT_CREATION_PROHIBITED",
        )
        # Explicit published permission (signup AND multiple accounts) needs
        # no attestation at all.
        self.assertEqual(
            signup_permission_with_attestation(
                "account registration is permitted; multiple test accounts are allowed",
                "",
            ),
            "ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
        )

    def _env(self):
        return {
            f"H350_REG_{_program_env_handle('sample-program')}_ENABLED": "true",
            f"H350_REG_{_program_env_handle('sample-program')}_CONSENT": "true",
            f"H350_REG_{_program_env_handle('sample-program')}_ATTESTATION": self.NOTE,
        }

    def test_attestation_does_not_unlock_unclear_program_policy(self):
        program = {
            "handle": "sample-program",
            "research_eligible": True,
            "policy": "we have not decided whether test accounts are acceptable",
        }
        with patch.dict(os.environ, self._env(), clear=False):
            result = provision_configured_program_accounts(program)
        self.assertEqual(
            result["status"], "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED"
        )

    def test_provisioning_stays_blocked_for_published_prohibitions(self):
        program = {
            "handle": "sample-program",
            "research_eligible": True,
            "policy": "multiple accounts are not allowed",
        }
        with patch.dict(os.environ, self._env(), clear=False):
            result = provision_configured_program_accounts(program)
        self.assertEqual(
            result["status"], "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED"
        )

    def test_unclear_policy_without_attestation_stays_blocked_with_a_hint(self):
        program = {
            "handle": "sample-program",
            "research_eligible": True,
            "policy": "we have not decided whether test accounts are acceptable",
        }
        env = {
            key: value for key, value in self._env().items()
            if not key.endswith("_ATTESTATION")
        }
        with patch("hunter350.registration._OPERATOR_AUTH_PATH",
                   Path(tempfile.gettempdir()) / "absent-operator-auth.json"), \
             patch.dict(os.environ, env, clear=False):
            result = provision_configured_program_accounts(program)
        self.assertEqual(
            result["status"], "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED"
        )
        self.assertIn("published", str(result.get("hint")))
        self.assertNotIn("_ATTESTATION", str(result.get("hint")))


if __name__ == "__main__":
    unittest.main()
