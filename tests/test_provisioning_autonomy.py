"""Provisioning autonomy: policy-gated permissions, auto field maps,
discovered endpoints, and the verification-enforcement research probe."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.fernet import Fernet

from hunter350 import registration
from hunter350.account_access import signup_permission_resolved
from hunter350.autonomous import (
    _account_setup_email_suppressed,
    _discover_registration_configuration,
    _run_verification_enforcement_probe,
)
from hunter350.policy import activity_policy_allows
from hunter350.registration import (
    RegistrationResult,
    _program_env_handle,
    _registration_opted_in,
)

VALID_DOC = {
    "document": "operator_authorization",
    "authorized_by": "operator",
    "scope": "all_in_scope_targets",
    "grants": ["signup", "multiple_accounts", "autonomous_discovery"],
    "attestation_text": "Account registration is permitted by the operator; multiple test accounts are allowed.",
    "invariants": [
        "A published policy prohibition (ACCOUNT_CREATION_PROHIBITED) always wins.",
        "CAPTCHA, MFA, and email/phone verification are never bypassed.",
        "Discovery probes are non-creating and in-scope only.",
        "Discovered endpoints are re-validated by the guarded adapter.",
    ],
}
SAMPLE = _program_env_handle("sample-program")


def _with_operator_doc():
    return patch("hunter350.registration._OPERATOR_AUTH_PATH", _operator_doc_path())


def _operator_doc_path() -> Path:
    path = Path(tempfile.gettempdir()) / "operator-auth-for-autonomy-tests.json"
    path.write_text(json.dumps(VALID_DOC), encoding="utf-8")
    return path


class ResolvedPermissionTests(unittest.TestCase):
    def test_unclear_policy_stays_unclear_with_operator_authorization(self):
        with _with_operator_doc():
            self.assertEqual(
                signup_permission_resolved("no statement about accounts"),
                "ACCOUNT_CREATION_PERMISSION_UNCLEAR")

    def test_explicit_single_account_limit_blocks_two_account_provisioning(self):
        from hunter350.account_access import signup_permission_status
        for policy in (
            "Account registration is permitted; maximum of one test account.",
            "Researchers may create up to 1 researcher-owned account.",
            "One account per researcher.",
        ):
            with self.subTest(policy=policy):
                self.assertEqual(
                    signup_permission_status(policy),
                    "ACCOUNT_CREATION_PROHIBITED",
                )

    def test_published_prohibition_wins_over_operator_authorization(self):
        with _with_operator_doc():
            self.assertEqual(
                signup_permission_resolved("account registration is prohibited"),
                "ACCOUNT_CREATION_PROHIBITED")

    def test_asset_level_prohibition_wins(self):
        with _with_operator_doc():
            self.assertEqual(
                signup_permission_resolved("no statement", "never create accounts here"),
                "ACCOUNT_CREATION_PROHIBITED")

    def test_unclear_stays_unclear_without_operator_authorization(self):
        with patch("hunter350.registration._OPERATOR_AUTH_PATH",
                   Path(tempfile.gettempdir()) / "absent.json"):
            self.assertEqual(
                signup_permission_resolved("no statement about accounts"),
                "ACCOUNT_CREATION_PERMISSION_UNCLEAR")

    def test_activity_policy_does_not_treat_operator_auth_as_program_permission(self):
        with _with_operator_doc():
            self.assertFalse(activity_policy_allows("no statement about accounts",
                                                    activity="account_creation"))


class OptInTests(unittest.TestCase):
    def test_explicit_true_and_false(self):
        with patch.dict(os.environ, {f"H350_REG_{SAMPLE}_ENABLED": "true"}):
            self.assertTrue(_registration_opted_in(SAMPLE))
        with patch.dict(os.environ, {f"H350_REG_{SAMPLE}_ENABLED": "false"}):
            self.assertFalse(_registration_opted_in(SAMPLE))

    def test_unset_defers_to_operator_authorization(self):
        with _with_operator_doc():
            self.assertTrue(_registration_opted_in(SAMPLE))
        with patch("hunter350.registration._OPERATOR_AUTH_PATH",
                   Path(tempfile.gettempdir()) / "absent.json"):
            self.assertFalse(_registration_opted_in(SAMPLE))


class AutoFieldMapTests(unittest.TestCase):
    def setUp(self):
        self.program = {"handle": "sample-program",
                        "research_eligible": True,
                        "policy": "Account registration is allowed. Multiple test accounts are allowed."}
        self.endpoint = "https://admin.example.com/api/v1/users"

    def test_email_envs_build_computed_field_maps_for_the_adapter(self):
        env = {
            f"H350_REG_{SAMPLE}_ENABLED": "true",
            f"H350_REG_{SAMPLE}_A_EMAIL": "researcher-a@example.com",
            f"H350_REG_{SAMPLE}_B_EMAIL": "researcher-b@example.com",
            f"H350_REG_{SAMPLE}_ENDPOINT": self.endpoint,
        }
        captured = {}

        def fake_provision(**kwargs):
            captured[kwargs["account_label"]] = dict(kwargs)
            return RegistrationResult("CREATED_EPHEMERAL", "explicit_rest_json",
                                      kwargs["account_label"], token="tok-" + kwargs["account_label"])

        with tempfile.TemporaryDirectory() as directory:
            vault_env = {"HUNTER350_ACCOUNT_VAULT_KEY": Fernet.generate_key().decode(),
                         "HUNTER350_ACCOUNT_VAULT_PATH": str(Path(directory) / "vault.bin")}
            with patch.dict(os.environ, {**env, **vault_env}, clear=False), \
                 patch("hunter350.program_library.fetch_program_details",
                       return_value=dict(self.program)), \
                 patch("hunter350.registration._registration_endpoint_is_currently_allowed",
                       return_value=True), \
                 patch.object(registration.ExplicitRestJsonAdapter, "provision",
                              side_effect=fake_provision), \
                 patch("hunter350.registration._eligible_registration_assets",
                       return_value=[SimpleNamespace(identifier="admin.example.com", instruction="")]):
                result = registration.provision_configured_program_accounts(self.program)
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        self.assertEqual(captured["A"]["field_map"]["email"], "$ENV:" + f"H350_REG_{SAMPLE}_A_EMAIL")
        self.assertEqual(captured["A"]["sibling_map"]["email"], "$ENV:" + f"H350_REG_{SAMPLE}_B_EMAIL")
        self.assertEqual(captured["A"]["field_map"]["username"], "$GENERATE:USERNAME")
        self.assertEqual(captured["B"]["field_map"]["email"], "$ENV:" + f"H350_REG_{SAMPLE}_B_EMAIL")

    def test_discovered_endpoint_used_when_env_endpoint_absent(self):
        env = {
            f"H350_REG_{SAMPLE}_ENABLED": "true",
            f"H350_REG_{SAMPLE}_A_EMAIL": "researcher-a@example.com",
            f"H350_REG_{SAMPLE}_B_EMAIL": "researcher-b@example.com",
        }
        captured = {}

        def fake_provision(**kwargs):
            captured.update(kwargs)
            return RegistrationResult("CREATED_EPHEMERAL", "explicit_rest_json",
                                      kwargs["account_label"], token="tok-" + kwargs["account_label"])

        with tempfile.TemporaryDirectory() as directory:
            vault_env = {"HUNTER350_ACCOUNT_VAULT_KEY": Fernet.generate_key().decode(),
                         "HUNTER350_ACCOUNT_VAULT_PATH": str(Path(directory) / "vault.bin")}
            with patch.dict(os.environ, {**env, **vault_env}, clear=False), \
                 patch("hunter350.program_library.fetch_program_details",
                       return_value=dict(self.program)), \
                 patch("hunter350.registration._registration_endpoint_is_currently_allowed",
                       return_value=True), \
                 patch.object(registration.ExplicitRestJsonAdapter, "provision",
                              side_effect=fake_provision), \
                 patch("hunter350.registration._eligible_registration_assets",
                       return_value=[SimpleNamespace(identifier="admin.example.com", instruction="")]):
                result = registration.provision_configured_program_accounts(
                    self.program,
                    discovered={"endpoint": self.endpoint, "fields": ["email", "password"]})
        self.assertEqual(result["status"], "ACCOUNTS_READY")
        self.assertEqual(captured["endpoint"], self.endpoint)


class VerificationProbeTests(unittest.TestCase):
    def test_probe_runs_once_records_evidence_and_never_stores_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            memory_path = str(Path(directory) / "state.json")

            class FakeMemory:
                def __init__(self):
                    self.inner = _StubMemory(memory_path)

                def registration_discovery_cache(self, handle):
                    return self.inner.registration_discovery_cache(handle)

                def record_registration_discovery(self, handle, data):
                    self.inner.record_registration_discovery(handle, data)

            memory = FakeMemory()
            memory.record_registration_discovery("sample-program", {
                "status": "DISCOVERED", "endpoint": "https://admin.example.com/api/v1/users",
                "fields": ["email", "password"],
                "login_candidates": ["https://admin.example.com/api/v1/auth/login"],
            })
            result = {
                "status": "CREATED_NO_TOKEN", "created": 0,
                "accounts": {"A": "CREATED_NO_TOKEN"},
                "probe": {"username": "h350-a-secret", "password": "pw-secret",
                          "label": "A", "result_status": "CREATED_NO_TOKEN"},
            }
            captured = {}

            def fake_probe(endpoint, username, password, *, allowed_origins):
                captured.update({"endpoint": endpoint, "username": username,
                                 "password": password, "origins": allowed_origins})
                return {"enforced": False, "status": 200, "reason": "session issued"}

            account_request = {"origins": ["admin.example.com"]}
            with patch("hunter350.registration_discovery.probe_verification_enforcement",
                       side_effect=fake_probe):
                _run_verification_enforcement_probe("sample-program", result, memory, account_request)
            self.assertEqual(captured["username"], "h350-a-secret")
            self.assertEqual(captured["password"], "pw-secret")
            self.assertIn("admin.example.com", captured["origins"])
            self.assertNotIn("probe", result)
            cached = memory.registration_discovery_cache("sample-program")
            self.assertIn("NOT_ENFORCED", cached["verification_enforcement"])
            # Credentials must never reach the persisted state.
            state_text = Path(memory_path).read_text()
            self.assertNotIn("h350-a-secret", state_text)
            self.assertNotIn("pw-secret", state_text)

    def test_ready_accounts_skip_the_probe(self):
        result = {"status": "ACCOUNTS_READY", "created": 2, "accounts": {}}
        with patch("hunter350.registration_discovery.probe_verification_enforcement") as probe:
            _run_verification_enforcement_probe("sample-program", result, None, {"origins": []})
        probe.assert_not_called()


class DiscoveryDispatchTests(unittest.TestCase):
    def test_no_origins_short_circuits_without_network(self):
        result = _discover_registration_configuration("sample-program", {"origins": []})
        self.assertEqual(result["status"], "DISCOVERY_NO_ORIGINS")

    def test_discovery_never_probes_when_scanner_policy_denies(self):
        program = {
            "handle": "sample-program", "research_eligible": True, "policy": "Automated testing is prohibited.",
            "_scope": [{"id": "admin", "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "admin.example.com",
                "eligible_for_submission": True, "eligible_for_bounty": False,
                "reference": "scope-admin", "instruction": "",
            }}],
        }
        with patch("hunter350.registration_discovery.discover_signup_config") as discover:
            result = _discover_registration_configuration(
                "sample-program", {"origins": ["admin.example.com"]}, program=program)
        self.assertEqual(result["status"], "DISCOVERY_NOT_AUTHORIZED")
        discover.assert_not_called()

    def test_discovery_respects_path_scoped_assets_and_hourly_pacing(self):
        path_program = {
            "handle": "sample-program", "research_eligible": True, "policy": "Automated security testing is permitted.",
            "_scope": [{"id": "app", "attributes": {
                "asset_type": "URL", "asset_identifier": "https://admin.example.com/app",
                "eligible_for_submission": True, "eligible_for_bounty": False,
                "reference": "scope-app", "instruction": "",
            }}],
        }
        with patch("hunter350.registration_discovery.discover_signup_config") as discover:
            result = _discover_registration_configuration(
                "sample-program", {"origins": ["admin.example.com"]}, program=path_program)
        self.assertEqual(result["status"], "DISCOVERY_NOT_AUTHORIZED")
        discover.assert_not_called()
        hourly_program = {
            "handle": "sample-program", "research_eligible": True, "policy": "Automated security testing is permitted. 1 request per hour",
            "_scope": [{"id": "admin", "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "admin.example.com",
                "eligible_for_submission": True, "eligible_for_bounty": False,
                "reference": "scope-admin", "instruction": "",
            }}],
        }
        captured = {}
        def fake_discover(_origins, **kwargs):
            captured.update(kwargs)
            return {"status": "NO_CANDIDATE"}
        with patch("hunter350.registration_discovery.discover_signup_config", side_effect=fake_discover):
            _discover_registration_configuration(
                "sample-program", {"origins": ["admin.example.com"]}, program=hourly_program)
        self.assertEqual(captured["probe_delay"], 3600.0)
    def test_discovery_dispatch_passes_observed_origins(self):
        captured = {}

        def fake_discover(origins, **kwargs):
            captured.update({"origins": set(origins), **kwargs})
            return {"status": "DISCOVERED", "endpoint": "https://admin.example.com/api/v1/users",
                    "fields": ["email"], "evidence": [], "requests": 3}

        program = {
            "handle": "sample-program",
            "research_eligible": True,
            "policy": "Automated security testing is permitted.",
            "_scope": [{
                "id": "admin", "attributes": {
                    "asset_type": "DOMAIN", "asset_identifier": "admin.example.com",
                    "eligible_for_submission": True, "eligible_for_bounty": False,
                    "reference": "scope-admin", "instruction": "",
                },
            }],
        }
        with patch("hunter350.registration_discovery.discover_signup_config",
                   side_effect=fake_discover):
            result = _discover_registration_configuration(
                "sample-program", {"origins": ["admin.example.com"]}, program=program)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(captured["origins"], {"admin.example.com"})
        self.assertEqual(captured["max_requests"], 96)
        self.assertEqual(captured["probe_delay"], 1.0)
        self.assertEqual(captured["seed_candidates"], [])


class _StubMemory:
    """Minimal stand-in exposing only the discovery-cache surface."""

    def __init__(self, path: str):
        from hunter350.research_memory import ResearchMemory
        self._memory = ResearchMemory(path)

    def registration_discovery_cache(self, handle):
        return self._memory.registration_discovery_cache(handle)

    def record_registration_discovery(self, handle, data):
        self._memory.record_registration_discovery(handle, data)



class AccountSetupNotificationPolicyTests(unittest.TestCase):
    def test_operator_authorization_does_not_suppress_human_help_email(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(_account_setup_email_suppressed({
                "program": "sample-program", "operator_authorized": True,
            }))

    def test_global_explicit_email_opt_out_is_honored(self):
        with patch.dict(os.environ, {"H350_ACCT_EMAIL_SKIP": "true"}, clear=True):
            self.assertTrue(_account_setup_email_suppressed({"program": "sample-program"}))

    def test_program_specific_email_opt_out_is_honored(self):
        with patch.dict(os.environ, {"H350_ACCT_EMAIL_SKIP_SAMPLE_PROGRAM": "yes"}, clear=True):
            self.assertTrue(_account_setup_email_suppressed({"program": "sample-program"}))

    def test_email_opt_out_does_not_depend_on_operator_authorization(self):
        with patch.dict(os.environ, {"H350_ACCT_EMAIL_SKIP": "false"}, clear=True):
            self.assertFalse(_account_setup_email_suppressed({
                "program": "sample-program", "operator_authorized": False,
            }))


if __name__ == "__main__":
    unittest.main()


class ProvisioningNeededTests(unittest.TestCase):
    """Regression: csrf-only programs (requires_two_accounts=False) must
    still reach provisioning and autonomous discovery - wickr never did
    before this fix, because the branch required a two-account class."""

    def test_one_account_program_needs_provisioning(self):
        from hunter350.autonomous import _provisioning_needed
        request = {"needed": True, "requires_two_accounts": False,
                   "credentials_ready": False, "classes": ["csrf"]}
        self.assertTrue(_provisioning_needed(request))

    def test_two_account_program_needs_provisioning(self):
        from hunter350.autonomous import _provisioning_needed
        request = {"needed": True, "requires_two_accounts": True,
                   "credentials_ready": False, "classes": ["idor"]}
        self.assertTrue(_provisioning_needed(request))

    def test_ready_credentials_skip_provisioning(self):
        from hunter350.autonomous import _provisioning_needed
        self.assertFalse(_provisioning_needed(
            {"needed": True, "requires_two_accounts": False,
             "credentials_ready": True}))

    def test_not_needed_programs_never_provision(self):
        from hunter350.autonomous import _provisioning_needed
        self.assertFalse(_provisioning_needed({"needed": False,
                                               "credentials_ready": False}))
        self.assertFalse(_provisioning_needed({}))


class ReadinessLineTests(unittest.TestCase):
    def _env(self, env_handle):
        return {
            f"H350_REG_{env_handle}_A_EMAIL": "researcher-a@example.com",
            f"H350_REG_{env_handle}_B_EMAIL": "researcher-b@example.com",
        }

    def test_readiness_line_reports_each_input_state(self):
        import os
        import tempfile
        from pathlib import Path

        from hunter350.autonomous import _provisioning_readiness_line
        from hunter350.research_memory import ResearchMemory
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "state.json"))
            env_handle = _program_env_handle("sample-program")
            with _with_operator_doc(), \
                 patch.dict(os.environ, self._env(env_handle), clear=False), \
                 patch("hunter350.account_vault.AccountVault") as vault:
                vault.return_value.health_status.return_value = {"status": "READY"}
                line = _provisioning_readiness_line("sample-program", memory)
        self.assertIn("opt_in=True", line)
        self.assertIn("operator_auth=loaded", line)
        self.assertIn("vault=ready(READY)", line)
        self.assertIn("emails=A,B", line)
        self.assertIn("endpoint=none(discovery-will-run)", line)
        self.assertIn("field_maps=auto-from-emails", line)

    def test_readiness_line_never_contains_secret_values(self):
        import os
        import tempfile
        from pathlib import Path

        from hunter350.autonomous import _provisioning_readiness_line
        from hunter350.research_memory import ResearchMemory
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "state.json"))
            env_handle = _program_env_handle("sample-program")
            env = {**self._env(env_handle),
                   f"H350_REG_{env_handle}_A_EMAIL": "secret-inbox@example.com",
                   "HUNTER350_ACCOUNT_VAULT_KEY": "super-secret-key-value"}
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.account_vault.AccountVault",
                       side_effect=Exception("InvalidToken")):
                line = _provisioning_readiness_line("sample-program", memory)
        self.assertNotIn("secret-inbox", line)
        self.assertNotIn("super-secret-key-value", line)
        self.assertIn("NOT_READY", line)


class RetainedLeadsFallbackTests(unittest.TestCase):
    """Regression: with selective-AI triage skipped (empty per-cycle tasks),
    retained auth-class leads must still drive the account provisioning
    evaluation - wickr (csrf-only) sat with needed=False for many cycles."""

    def test_account_request_uses_retained_leads_when_tasks_empty(self):
        from hunter350.account_access import account_request_summary
        program = {"handle": "sample-program", "url": "https://manual_program_library.com/sample-program",
                   "policy": "no statement about accounts"}
        task = {"class": "csrf", "endpoint": "https://admin.example.com/api/transfer"}
        leads = [{"class": "csrf", "endpoint": "https://admin.example.com/api/transfer",
                  "investigation_status": "OPEN"}]
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "absent.json"
            with patch("hunter350.registration._OPERATOR_AUTH_PATH", missing):
                from_tasks = account_request_summary(program, [task])
                from_leads = account_request_summary(program, [])
                fallback = account_request_summary(program, leads)
        self.assertEqual(from_tasks["needed"], True)
        self.assertEqual(from_leads["needed"], False)  # empty tasks -> not needed (old behavior)
        self.assertEqual(fallback["needed"], True)     # retained leads keep it alive
        self.assertEqual(fallback["classes"], ["csrf"])

    def test_lead_rows_without_auth_classes_do_not_trigger(self):
        from hunter350.account_access import account_request_summary
        program = {"handle": "sample-program", "url": "https://manual_program_library.com/sample-program",
                   "policy": "no statement about accounts"}
        leads = [{"class": "clickjacking", "endpoint": "https://admin.example.com/"}]
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "absent.json"
            with patch("hunter350.registration._OPERATOR_AUTH_PATH", missing):
                request = account_request_summary(program, leads)
        self.assertEqual(request["needed"], False)


class StalePendingAIExpiryTests(unittest.TestCase):
    def test_untouched_pending_tasks_expire_after_three_days(self):
        import time as time_module

        from hunter350.research_memory import ResearchMemory
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "state.json"))
            memory.record_ai_pending("sample-program", "PRIMARY_ANALYSIS_PENDING",
                                     {"status": "ALL_PROVIDERS_COOLDOWN"})
            # A fresh deferral is retained.
            self.assertEqual(len(memory.pending_ai_tasks()), 1)
            # An old deferral (pre-dating updated_epoch) is drained.
            stale = memory.state["ai_pending"]
            for row in stale.values():
                row.pop("updated_epoch", None)
            memory.save()
            drained = memory.pending_ai_tasks(now=time_module.time() + 10 * 86_400)
        self.assertEqual(drained, [])


class CanonicalAuthClassTests(unittest.TestCase):
    """Check labels and compound hints must canonicalize onto AUTH_CLASSES.

    Retained leads carry check names (CSRF_TOKEN_REFLECTION) and surface hints
    can be compound (csrf-token-reflection); raw string matching missed both and
    starved provisioning evaluation for csrf-only programs such as wickr.
    """

    def test_check_labels_and_compound_hints_map_to_canonical_classes(self):
        from hunter350.account_access import canonical_auth_class
        self.assertEqual(canonical_auth_class("CSRF_TOKEN_REFLECTION"), "csrf")
        self.assertEqual(canonical_auth_class("csrf-token-reflection"), "csrf")
        self.assertEqual(canonical_auth_class("auth_bypass"), "authentication")
        self.assertEqual(canonical_auth_class("bola"), "idor")
        self.assertEqual(canonical_auth_class("authz_headers"), "authorization")
        self.assertEqual(canonical_auth_class("websocket_hijack"), "websocket")
        self.assertEqual(canonical_auth_class("idor"), "idor")
        # Non-authorization vocabulary stays unrecognized in the auth set.
        self.assertEqual(canonical_auth_class("clickjacking"), "")
        self.assertEqual(canonical_auth_class("ssrf"), "")
        # ...but is preserved when the caller's vocabulary includes it.
        self.assertEqual(canonical_auth_class("ssrf", {"ssrf"}), "ssrf")
        self.assertEqual(canonical_auth_class(""), "")

    def test_retained_sources_build_canonical_request_tasks(self):
        from hunter350.account_access import retained_auth_request_tasks
        rows = retained_auth_request_tasks(
            chain_rows=[{"class": "idor", "endpoint": "https://a.example.com/api/user"}],
            lead_rows=[{"class": "CSRF_TOKEN_REFLECTION",
                        "target": "https://a.example.com/session"}],
            hint_pairs=[("csrf-token-reflection", "https://a.example.com/session")],
        )
        self.assertEqual(rows, [
            {"class": "idor", "endpoint": "https://a.example.com/api/user"},
            {"class": "csrf", "endpoint": "https://a.example.com/session"},
        ])

    def test_non_https_and_unrecognized_rows_are_dropped(self):
        from hunter350.account_access import retained_auth_request_tasks
        rows = retained_auth_request_tasks(
            chain_rows=[{"class": "clickjacking", "endpoint": "https://a.example.com/"}],
            lead_rows=[{"class": "OPEN_REDIRECT_CANARY", "target": "http://a.example.com/x"}],
            hint_pairs=[("", "https://a.example.com/y")],
        )
        self.assertEqual(rows, [])

    def test_canonicalized_rows_drive_provisioning_evaluation(self):
        from hunter350.account_access import (
            account_request_summary,
            retained_auth_request_tasks,
        )
        program = {"handle": "sample-program", "url": "https://manual_program_library.com/sample-program",
                   "policy": "no statement about accounts"}
        rows = retained_auth_request_tasks(
            lead_rows=[{"class": "CSRF_TOKEN_REFLECTION",
                        "target": "https://admin.example.com/api/transfer"}])
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "absent.json"
            with patch("hunter350.registration._OPERATOR_AUTH_PATH", missing):
                request = account_request_summary(program, rows)
        self.assertEqual(request["needed"], True)
        self.assertEqual(request["classes"], ["csrf"])
