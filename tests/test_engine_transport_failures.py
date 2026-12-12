"""Regression tests for worker transport failures and response metadata redaction."""
import unittest
from email.message import Message
from urllib.error import URLError
from unittest.mock import patch

from hunter350 import engine


class EngineTransportFailureTests(unittest.TestCase):
    def test_dns_resolution_failure_is_returned_not_raised_for_get(self):
        with patch.object(engine, "safe_https_opener", side_effect=URLError("dns failure")):
            result = engine.observe_url("https://example.com/")
        self.assertEqual(result["error"], "URLError")
        self.assertEqual(result["observations"], [])

    def test_dns_resolution_failure_is_returned_not_raised_for_cors(self):
        with patch.object(engine, "safe_https_opener", side_effect=URLError("dns failure")):
            result = engine.probe_cors("https://example.com/")
        self.assertEqual(result["status"], None)
        self.assertEqual(result["error"], "URLError")

    def test_response_secrets_and_redirect_locations_are_redacted(self):
        headers = Message()
        headers["Server"] = "nginx"
        headers["Location"] = "https://example.com/reset?token=secret"
        headers["X-Api-Key"] = "secret-key"
        headers["Set-Cookie"] = "session=secret"
        headers["WWW-Authenticate"] = "Bearer secret"
        safe = engine._safe_response_headers(headers)
        self.assertEqual(safe["Server"], "nginx")
        for name in ("Location", "X-Api-Key", "Set-Cookie", "WWW-Authenticate"):
            self.assertEqual(safe[name], "[REDACTED]")


if __name__ == "__main__":
    unittest.main()
