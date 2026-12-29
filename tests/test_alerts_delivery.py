"""SMTP delivery retry tests; no real network or credentials are used."""
from __future__ import annotations

import smtplib
import ssl
import unittest
from email.message import EmailMessage
from unittest.mock import patch

from hunter350.alerts import (
    SMTPDeliveryUncertain,
    _send,
    _send_detailed_report_now,
    alert_recipient,
    send_account_setup_request,
)


class _SMTP:
    def __init__(self):
        self.sent = 0
        self.tls_contexts = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def ehlo(self):
        return 250, b"ok"

    def starttls(self, *, context=None):
        self.tls_contexts.append(context)
        return 220, b"ready"

    def login(self, user, password):
        return 235, b"authenticated"

    def send_message(self, message):
        self.sent += 1


class SMTPDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict("os.environ", {
            "SMTP_HOST": "smtp.example.test",
            "SMTP_PORT": "587",
            "SMTP_USER": "researcher@example.test",
            "SMTP_APP_PASSWORD": "test-only-secret",
            "ALERT_TO": "reviewer@example.test",
            "HUNTER350_SMTP_ATTEMPTS": "3",
        })
        self.env.start()

    def tearDown(self):
        self.env.stop()

    def _message(self):
        msg = EmailMessage()
        msg["Subject"] = "Hunter350 test"
        msg.set_content("manual review only")
        return msg

    def test_transient_disconnect_retries_and_sends(self):
        smtp = _SMTP()
        with patch("hunter350.alerts.smtplib.SMTP",
                   side_effect=[smtplib.SMTPServerDisconnected("temporary"), smtp]) as connect, \
             patch("hunter350.alerts.time.sleep") as sleep:
            _send(self._message())
        self.assertEqual(connect.call_count, 2)
        self.assertEqual(smtp.sent, 1)
        self.assertEqual(len(smtp.tls_contexts), 1)
        context = smtp.tls_contexts[0]
        self.assertIsInstance(context, ssl.SSLContext)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        sleep.assert_called_once_with(1)

    def test_authentication_failure_is_not_retried(self):
        failure = smtplib.SMTPAuthenticationError(535, b"denied")
        with patch("hunter350.alerts.smtplib.SMTP", side_effect=failure) as connect, \
             patch("hunter350.alerts.time.sleep") as sleep:
            with self.assertRaises(smtplib.SMTPAuthenticationError):
                _send(self._message())
        self.assertEqual(connect.call_count, 1)
        sleep.assert_not_called()

    def test_ambiguous_disconnect_during_send_is_not_retried(self):
        class FailingSend(_SMTP):
            def send_message(self, message):
                raise smtplib.SMTPServerDisconnected("delivery outcome ambiguous")

        with patch("hunter350.alerts.smtplib.SMTP", return_value=FailingSend()) as connect, \
             patch("hunter350.alerts.time.sleep") as sleep:
            with self.assertRaises(SMTPDeliveryUncertain):
                _send(self._message())
        self.assertEqual(connect.call_count, 1)
        sleep.assert_not_called()

    def test_invalid_port_is_rejected_before_connect(self):
        with patch.dict("os.environ", {"SMTP_PORT": "70000"}), \
             patch("hunter350.alerts.smtplib.SMTP") as connect:
            with self.assertRaisesRegex(RuntimeError, "SMTP_PORT"):
                _send(self._message())
        connect.assert_not_called()

    def test_attempt_count_is_bounded(self):
        with patch.dict("os.environ", {"HUNTER350_SMTP_ATTEMPTS": "100"}), \
             patch("hunter350.alerts.smtplib.SMTP",
                   side_effect=smtplib.SMTPServerDisconnected("temporary")) as connect, \
             patch("hunter350.alerts.time.sleep"):
            with self.assertRaises(smtplib.SMTPServerDisconnected):
                _send(self._message())
        self.assertEqual(connect.call_count, 5)


    def test_missing_or_blank_recipient_falls_back_to_researcher_email(self):
        with patch.dict("os.environ", {"ALERT_TO": ""}):
            self.assertEqual(alert_recipient(), "Ineed2pnaga@gmail.com")

    def test_multiple_or_malformed_recipients_are_rejected_before_connect(self):
        for invalid in ("one@example.test, two@example.test", "not-an-email", "@example.test",
                        "support@hcaptcha.com", "security@hcaptcha.com"):
            with self.subTest(invalid=invalid):
                with patch.dict("os.environ", {"ALERT_TO": invalid}):
                    with patch("hunter350.alerts.smtplib.SMTP") as connect:
                        with self.assertRaises(RuntimeError):
                            _send(self._message())
                        connect.assert_not_called()

    def test_detailed_poc_report_always_routes_to_researcher_not_alert_override(self):
        smtp = _SMTP()
        captured = []
        original = smtp.send_message
        def capture(message):
            captured.append(message)
            original(message)
        smtp.send_message = capture
        with patch.dict("os.environ", {"ALERT_TO": "wrong-destination@example.test"}), \
             patch("hunter350.alerts.smtplib.SMTP", return_value=smtp):
            _send_detailed_report_now("PoC and reproduction notes for manual review.")
        self.assertEqual(captured[0]["To"], "Ineed2pnaga@gmail.com")
        self.assertEqual(smtp.sent, 1)

    def test_account_setup_enquiry_always_routes_to_researcher(self):
        smtp = _SMTP()
        captured = []
        original = smtp.send_message
        def capture(message):
            captured.append(message)
            original(message)
        smtp.send_message = capture
        request = {
            "program": "hcaptcha",
            "program_url": "https://github.com/hCaptcha/bounties",
            "origins": ["www.hcaptcha.com"],
            "classes": ["account_lifecycle"],
            "requires_two_accounts": False,
            "credentials_ready": False,
            "signup_permission": "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
            "secret_names": {"owner": "HCAPTCHA_OWNER_TOKEN"},
        }
        with patch.dict("os.environ", {"ALERT_TO": "wrong-destination@example.test"}), \
             patch("hunter350.alerts.smtplib.SMTP", return_value=smtp):
            send_account_setup_request(request)
        self.assertEqual(captured[0]["To"], "Ineed2pnaga@gmail.com")
        self.assertNotIn("support@hcaptcha.com", captured[0].get_content())
        self.assertNotIn("security@hcaptcha.com", captured[0].get_content())

    def test_send_uses_researcher_default_when_alert_to_is_blank(self):
        smtp = _SMTP()
        message = self._message()
        with patch.dict("os.environ", {"ALERT_TO": ""}), \
             patch("hunter350.alerts.smtplib.SMTP", return_value=smtp):
            _send(message)
        self.assertEqual(message["To"], "Ineed2pnaga@gmail.com")
        self.assertEqual(smtp.sent, 1)


class AccountSetupEmailTests(unittest.TestCase):
    def _request(self, **overrides):
        request = {
            "program": "sample-program",
            "program_url": "https://hackerone.com/sample-program",
            "origins": ["app.example"],
            "classes": ["csrf"],
            "requires_two_accounts": False,
            "credentials_ready": False,
            "signup_permission": "ACCOUNT_CREATION_PERMISSION_UNCLEAR",
            "secret_names": {
                "account_a": "H350_ACCT_SAMPLE_PROGRAM_A_TOKEN",
                "account_b": "H350_ACCT_SAMPLE_PROGRAM_B_TOKEN",
                "owner": "H350_ACCT_SAMPLE_PROGRAM_OWNER_TOKEN",
                "resource_id": "H350_ACCT_SAMPLE_PROGRAM_RESOURCE_ID",
                "marker": "H350_ACCT_SAMPLE_PROGRAM_MARKER",
                "target_template": "H350_ACCT_SAMPLE_PROGRAM_TARGET_TEMPLATE",
            },
        }
        request.update(overrides)
        return request

    def test_single_account_classes_ask_for_owner_token_not_ab_pair(self):
        with patch("hunter350.alerts._send") as send:
            send_account_setup_request(self._request(
                requires_two_accounts=False,
                signup_permission="ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
            ))
        body = send.call_args.args[0].get_content()
        self.assertIn("Owner bootstrap token secret name: H350_ACCT_SAMPLE_PROGRAM_OWNER_TOKEN", body)
        self.assertIn("program policy permits researcher-created accounts", body)
        self.assertNotIn("Account A bootstrap token secret name:", body)

    def test_two_account_classes_ask_for_distinct_ab_pair(self):
        with patch("hunter350.alerts._send") as send:
            send_account_setup_request(self._request(
                requires_two_accounts=True, classes=["idor"],
                signup_permission="ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
            ))
        body = send.call_args.args[0].get_content()
        self.assertIn("Account A bootstrap token secret name: H350_ACCT_SAMPLE_PROGRAM_A_TOKEN", body)
        self.assertIn("Account B bootstrap token secret name: H350_ACCT_SAMPLE_PROGRAM_B_TOKEN", body)


    def test_unclear_permission_requests_policy_review_not_account_creation(self):
        with patch("hunter350.alerts._send") as send:
            send_account_setup_request(self._request())
        body = send.call_args.args[0].get_content()
        self.assertIn("Do NOT create or register a new account yet", body)
        self.assertIn("review the current official program rules", body)
        self.assertNotIn("Owner bootstrap token secret name:", body)
        self.assertNotIn("Resource ID secret name:", body)

    def test_multiple_accounts_without_written_authorization_explains_hcaptcha_blocker(self):
        with patch("hunter350.alerts._send") as send:
            send_account_setup_request(self._request(
                signup_permission="ACCOUNT_CREATION_PROHIBITED",
                requires_two_accounts=True,
                classes=["idor"],
            ))
        body = send.call_args.args[0].get_content()
        self.assertIn("more than one account without written authorization", body)
        self.assertIn("two-account authorization-testing workflow is therefore blocked", body)
        self.assertIn("does not itself grant permission to create a single researcher account", body)
        self.assertNotIn("Owner bootstrap token secret name:", body)
        self.assertNotIn("Account A bootstrap token secret name:", body)

    def test_explicit_permission_allows_manual_setup_guidance(self):
        with patch("hunter350.alerts._send") as send:
            send_account_setup_request(self._request(
                signup_permission="ACCOUNT_CREATION_EXPLICITLY_ALLOWED",
                registration_status="HUMAN_VERIFICATION_REQUIRED",
            ))
        body = send.call_args.args[0].get_content()
        self.assertIn("create the account through the official signup flow", body)
        self.assertIn("finish that verification yourself", body)
        self.assertIn("Hotd0g will resume only the affected", body)

    def test_request_email_never_contains_credential_values(self):
        request = self._request()
        request["secret_names"] = dict(request["secret_names"])
        with patch("hunter350.alerts._send") as send:
            send_account_setup_request(request)
        body = send.call_args.args[0].get_content()
        self.assertNotIn("secret-value", body)
        self.assertIn("No credentials should be emailed", body)


if __name__ == "__main__":
    unittest.main()
