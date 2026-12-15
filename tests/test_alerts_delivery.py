"""SMTP delivery retry tests; no real network or credentials are used."""
from __future__ import annotations

import smtplib
import unittest
from email.message import EmailMessage
from unittest.mock import patch

from hunter350.alerts import SMTPDeliveryUncertain, _send, alert_recipient


class _SMTP:
    def __init__(self):
        self.sent = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def ehlo(self):
        return 250, b"ok"

    def starttls(self):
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
        for invalid in ("one@example.test, two@example.test", "not-an-email", "@example.test"):
            with self.subTest(invalid=invalid):
                with patch.dict("os.environ", {"ALERT_TO": invalid}):
                    with patch("hunter350.alerts.smtplib.SMTP") as connect:
                        with self.assertRaisesRegex(RuntimeError, "exactly one valid email address"):
                            _send(self._message())
                        connect.assert_not_called()

    def test_send_uses_researcher_default_when_alert_to_is_blank(self):
        smtp = _SMTP()
        message = self._message()
        with patch.dict("os.environ", {"ALERT_TO": ""}), \
             patch("hunter350.alerts.smtplib.SMTP", return_value=smtp):
            _send(message)
        self.assertEqual(message["To"], "Ineed2pnaga@gmail.com")
        self.assertEqual(smtp.sent, 1)


if __name__ == "__main__":
    unittest.main()
