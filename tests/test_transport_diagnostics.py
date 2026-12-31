"""Network failure classification is stable and omits request-sensitive text."""
from __future__ import annotations

import io
import socket
import ssl
import unittest
from contextlib import redirect_stdout
from urllib.error import HTTPError, URLError

from hunter350.log_context import bind
from hunter350.safe_http import transport_error_fields


class TransportDiagnosticTests(unittest.TestCase):
    def test_classifies_dns_tls_timeout_connection_and_redirect(self):
        cases = [
            (URLError(socket.gaierror(socket.EAI_AGAIN, "Temporary DNS failure")), "dns"),
            (URLError(ssl.SSLError(1, "secret.example cert failure")), "tls"),
            (URLError(TimeoutError("secret request timeout")), "timeout"),
            (URLError(ConnectionRefusedError(111, "secret host")), "connection"),
            (HTTPError("https://secret.invalid/path", 302, "redirect", {}, None), "redirect"),
            (HTTPError("https://secret.invalid/path", 503, "provider down", {}, None), "http_response"),
        ]
        for exc, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(transport_error_fields(exc)["error_class"], expected)

    def test_transport_event_has_cycle_correlation_without_sensitive_strings(self):
        from hunter350.safe_http import _DiagnosticOpenerDirector

        opener = _DiagnosticOpenerDirector()
        output = io.StringIO()
        with bind(deployment_revision="a" * 40, boot_id="boot-1",
                  cycle_id="boot-1:000001", program_handle="hcaptcha"), redirect_stdout(output):
            # Exercise the same diagnostic wrapper without opening a network socket.
            opener._open = lambda *_a, **_k: (_ for _ in ()).throw(
                URLError(socket.gaierror(socket.EAI_NONAME, "secret.example"))
            )
            with self.assertRaises(URLError):
                opener.open("https://secret.example/private?token=never-log")
        line = output.getvalue()
        self.assertIn('"error_class":"dns"', line)
        self.assertIn('"cycle_id":"boot-1:000001"', line)
        self.assertIn('"program_handle":"hcaptcha"', line)
        self.assertNotIn("secret.example", line)
        self.assertNotIn("never-log", line)


if __name__ == "__main__":
    unittest.main()
