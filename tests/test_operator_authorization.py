"""Operator standing authorization: explicit grant, fail-closed loader."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350 import registration
from hunter350.registration import operator_authorization

VALID_DOC = {
    "document": "operator_authorization",
    "authorized_by": "operator",
    "scope": "all_in_scope_targets",
    "grants": ["signup", "multiple_accounts"],
    "attestation_text": "Account registration is permitted by the operator; multiple test accounts are allowed.",
    "invariants": [
        "A published policy prohibition (ACCOUNT_CREATION_PROHIBITED) always wins.",
        "CAPTCHA, MFA, and email/phone verification are never bypassed.",
        "Only explicitly configured REST JSON signup endpoints are used.",
        "Interrupted registration is held for manual reconciliation.",
    ],
}


class OperatorAuthorizationLoaderTests(unittest.TestCase):
    def test_committed_document_is_valid(self):
        document = operator_authorization()
        self.assertIsNotNone(document)
        self.assertTrue({"signup", "multiple_accounts"}.issubset(set(document["grants"])))

    def test_missing_or_corrupt_document_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "absent.json"
            with patch.object(registration, "_OPERATOR_AUTH_PATH", missing):
                self.assertIsNone(operator_authorization())
            corrupt = Path(tmp) / "broken.json"
            corrupt.write_text("{not json", encoding="utf-8")
            with patch.object(registration, "_OPERATOR_AUTH_PATH", corrupt):
                self.assertIsNone(operator_authorization())

    def test_partial_grants_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            for overrides in (
                {"grants": ["signup"]},
                {"scope": "single_target"},
                {"invariants": ["too few"]},
                {"invariants": ["no captcha mention here", "no prohibited mention", "x", "y"]},
                {"attestation_text": "short"},
            ):
                path = _valid_file(Path(tmp), **overrides)
                with patch.object(registration, "_OPERATOR_AUTH_PATH", path):
                    self.assertIsNone(operator_authorization(), overrides)


def _valid_file(root: Path, **overrides) -> Path:
    document = {**VALID_DOC, **overrides}
    path = root / "operator_authorization.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


class ProvisioningGateTests(unittest.TestCase):
    def _program(self, policy: str) -> dict:
        return {"handle": "sample-program", "research_eligible": True, "policy": policy}

    def test_operator_authorization_does_not_replace_program_signup_permission(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _valid_file(Path(tmp))
            with patch.object(registration, "_OPERATOR_AUTH_PATH", path), \
                 patch.dict("os.environ", {}, clear=False):
                for key in list(os.environ):
                    if key.startswith("H350_REG_"):
                        os.environ.pop(key)
                result = registration.provision_configured_program_accounts(self._program(
                    "No published statement about test accounts."))
        self.assertEqual(result["status"], "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED")

    def test_published_prohibition_still_wins_over_operator_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _valid_file(Path(tmp))
            with patch.object(registration, "_OPERATOR_AUTH_PATH", path):
                result = registration.provision_configured_program_accounts(self._program(
                    "Account registration is prohibited; one account per researcher."))
        self.assertEqual(result["status"], "BLOCKED_SIGNUP_PERMISSION_UNCLEAR_OR_PROHIBITED")

    def test_per_target_false_disables_despite_operator_authorization(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _valid_file(Path(tmp))
            env_handle = registration._program_env_handle("sample-program")
            with patch.object(registration, "_OPERATOR_AUTH_PATH", path), \
                 patch.dict("os.environ",
                            {f"H350_REG_{env_handle}_ENABLED": "false"}, clear=False):
                result = registration.provision_configured_program_accounts(self._program(
                    "No published statement about test accounts."))
        self.assertEqual(result["status"], "REGISTRATION_NOT_ENABLED")


class SummaryPermissionTests(unittest.TestCase):
    def test_summary_separates_operator_authorization_from_program_permission(self):
        from hunter350.account_access import account_request_summary
        program = {"handle": "sample-program", "url": "https://hackerone.com/sample-program",
                   "policy": "No published statement about test accounts."}
        task = {"class": "csrf", "endpoint": "https://admin.example.com/api"}
        with tempfile.TemporaryDirectory() as tmp:
            path = _valid_file(Path(tmp))
            with patch.object(registration, "_OPERATOR_AUTH_PATH", path):
                request = account_request_summary(program, [task])
        self.assertEqual(request["signup_permission"],
                         "ACCOUNT_CREATION_PERMISSION_UNCLEAR")
        self.assertTrue(request["operator_authorized"])

    def test_summary_keeps_unclear_without_operator_authorization(self):
        from hunter350.account_access import account_request_summary
        program = {"handle": "sample-program", "url": "https://hackerone.com/sample-program",
                   "policy": "No published statement about test accounts."}
        task = {"class": "csrf", "endpoint": "https://admin.example.com/api"}
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "absent.json"
            with patch.object(registration, "_OPERATOR_AUTH_PATH", missing):
                request = account_request_summary(program, [task])
        self.assertEqual(request["signup_permission"], "ACCOUNT_CREATION_PERMISSION_UNCLEAR")
        self.assertFalse(request["operator_authorized"])


class SetupEmailDecisionTests(unittest.TestCase):
    def test_operator_authorization_does_not_suppress_human_help_email(self):
        from hunter350.autonomous import _account_setup_email_suppressed
        self.assertFalse(_account_setup_email_suppressed(
            {"program": "sample-program",
             "signup_permission": "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
             "operator_authorized": True}))
        self.assertFalse(_account_setup_email_suppressed(
            {"program": "sample-program",
             "signup_permission": "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
             "operator_authorized": False}))

    def test_dispatch_records_before_sending(self):
        from hunter350.autonomous import _dispatch_account_setup_email
        events = []

        class FakeMemory:
            def record_account_setup_request(self, request):
                events.append("record")

        def failing_send(request):
            events.append("send")
            raise ConnectionError("smtp down")

        with patch("hunter350.autonomous.send_account_setup_request", side_effect=failing_send):
            _dispatch_account_setup_email(FakeMemory(), "sample-program", {"program": "sample-program"})
        self.assertEqual(events, ["record", "send"])

    def test_default_cooldown_is_seven_days(self):
        from hunter350.autonomous import _account_request_cooldown_hours
        with patch.dict("os.environ", {}, clear=False):
            os.environ.pop("HUNTER350_ACCOUNT_REQUEST_COOLDOWN_HOURS", None)
            self.assertEqual(_account_request_cooldown_hours(), 168)


if __name__ == "__main__":
    unittest.main()
