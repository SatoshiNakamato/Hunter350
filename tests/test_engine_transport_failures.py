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

    def test_cors_rate_limit_preserves_retry_after_seconds(self):
        with patch.object(engine, "safe_https_opener") as opener_factory:
            response = type("Response", (), {
                "status": 429, "headers": {"Retry-After": "180"},
                "__enter__": lambda self: self, "__exit__": lambda self, *args: False,
            })()
            opener_factory.return_value.open.return_value = response
            result = engine.probe_cors("https://example.com/")
        self.assertEqual(result["retry_after_seconds"], 180)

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
