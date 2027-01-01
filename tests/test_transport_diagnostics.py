"""Network failure classification is stable and omits request-sensitive text."""
from __future__ import annotations

import io
import socket
import ssl
import unittest
from contextlib import redirect_stdout
from urllib.error import HTTPError, URLError

from hunter350.log_context import bind
from hunter350.safe_http import (
    _reset_http_diagnostic_aggregator,
    transport_error_fields,
)


class TransportDiagnosticTests(unittest.TestCase):
    def setUp(self):
        _reset_http_diagnostic_aggregator()

    def tearDown(self):
        _reset_http_diagnostic_aggregator()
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

    def test_http_error_diagnostics_can_be_suppressed_for_handled_responses(self):
        # The encrypted state repository converts every HTTP status into a
        # normal return value (404 is its missing-object sentinel), so a
        # transport_failure line for each expected 404 is pure log noise:
        # three appear per backup publish. Callers that handle HTTP
        # responses themselves must be able to opt out, while genuine
        # transport failures (no HTTP response) still emit.
        from hunter350.safe_http import _DiagnosticOpenerDirector

        def always_http_error(*_a, **_k):
            raise HTTPError(
                "https://secret.invalid/state/manifest.json?ref=main",
                404, "Not Found", {}, io.BytesIO(b"{}"),
            )

        opener = _DiagnosticOpenerDirector(emit_http_errors=False)
        opener._open = always_http_error
        output = io.StringIO()
        with bind(deployment_revision="a" * 40, boot_id="boot-1",
                  cycle_id="boot-1:000001", program_handle="none"), \
                redirect_stdout(output), self.assertRaises(HTTPError):
            opener.open("https://secret.invalid/state/manifest.json?ref=main")
        self.assertNotIn("transport_failure", output.getvalue())

        # Default behavior is unchanged: HTTPError diagnostics still emit.
        default_opener = _DiagnosticOpenerDirector()
        default_opener._open = always_http_error
        output = io.StringIO()
        with bind(deployment_revision="a" * 40, boot_id="boot-1",
                  cycle_id="boot-1:000001", program_handle="none"), \
                redirect_stdout(output), self.assertRaises(HTTPError):
            default_opener.open("https://secret.invalid/state/manifest.json?ref=main")
        self.assertIn('"http_status":404', output.getvalue())

        # URLError diagnostics are unaffected by the HTTP-only opt-out.
        opener._open = lambda *_a, **_k: (_ for _ in ()).throw(
            URLError(socket.gaierror(socket.EAI_NONAME, "secret.example"))
        )
        output = io.StringIO()
        with bind(deployment_revision="a" * 40, boot_id="boot-1",
                  cycle_id="boot-1:000001", program_handle="none"), \
                redirect_stdout(output), self.assertRaises(URLError):
            opener.open("https://secret.example/private")
        self.assertIn('"error_class":"dns"', output.getvalue())

    def test_http_responses_are_not_logged_as_transport_failures(self):
        # An HTTP response (even 404/403) is a completed response, not a
        # transport failure. It stays diagnosable (status + error class)
        # but must not use the transport_failure event name, which is
        # reserved for failures with no HTTP response (DNS/TLS/connection).
        # Production logs showed routine 404s during chain revalidation
        # masquerading as transport failures.
        from hunter350.safe_http import _DiagnosticOpenerDirector

        opener = _DiagnosticOpenerDirector()
        opener._open = lambda *_a, **_k: (_ for _ in ()).throw(
            HTTPError("https://user:creds@secret.invalid/x?token=leakme",
                      404, "Not Found", {}, io.BytesIO(b"{}"))
        )
        output = io.StringIO()
        with bind(deployment_revision="a" * 40, boot_id="boot-1",
                  cycle_id="boot-1:000001", program_handle="hcaptcha"), \
                redirect_stdout(output), self.assertRaises(HTTPError):
            opener.open("https://user:creds@secret.invalid/x?token=leakme")
        line = output.getvalue()
        self.assertNotIn('"event":"transport_failure"', line)
        self.assertIn('"event":"http_error_response"', line)
        self.assertIn('"http_status":404', line)
        self.assertIn('"error_class":"http_response"', line)
        # Sanitized endpoint diagnostics carry the (public, in-scope) host
        # but never userinfo, query values, or deeper path segments.
        self.assertIn('"host":"secret.invalid"', line)
        self.assertIn('"path_class":"x"', line)
        self.assertNotIn("creds", line)
        self.assertNotIn("leakme", line)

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
                opener.open("https://user:creds@secret.example/private?token=never-log")
        line = output.getvalue()
        self.assertIn('"error_class":"dns"', line)
        self.assertIn('"cycle_id":"boot-1:000001"', line)
        self.assertIn('"program_handle":"hcaptcha"', line)
        # The sanitized host is present; credentials and query values are not.
        self.assertIn('"host":"secret.example"', line)
        self.assertIn('"path_class":"private"', line)
        self.assertNotIn("creds", line)
        self.assertNotIn("never-log", line)


if __name__ == "__main__":
    unittest.main()
