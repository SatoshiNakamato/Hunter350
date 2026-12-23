"""Regression coverage for central report redaction."""
import unittest

from hunter350.reporting import redact


class ReportingRedactionTests(unittest.TestCase):
    def test_redacts_quoted_and_unquoted_secret_keys(self):
        source = '{"access_token": "json-secret", "api_key":"key-secret"} password=plain-secret'
        result = redact(source)
        for secret in ("json-secret", "key-secret", "plain-secret"):
            self.assertNotIn(secret, result)
        self.assertIn('"access_token": "[REDACTED]"', result)

    def test_redacts_inline_authorization_and_cookie_headers(self):
        source = "request Authorization: Basic dXNlcjpwYXNz Cookie: session=private-cookie"
        result = redact(source)
        self.assertNotIn("dXNlcjpwYXNz", result)
        self.assertNotIn("private-cookie", result)

    def test_redacts_common_provider_key_prefixes_and_jwts(self):
        values = (
            "sk_live_" + "a" * 24,
            "rk_live_" + "b" * 24,
            "ghp_" + "c" * 24,
            "github_pat_" + "d" * 24,
            "xoxb-" + "e" * 24,
            "AKIA" + "F" * 16,
            "ASIA" + "G" * 16,
            "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 20,
        )
        result = redact(" ".join(values))
        for value in values:
            self.assertNotIn(value, result)

    def test_redacts_url_query_and_fragment_values(self):
        result = redact("https://example.test/path?access_token=secret&state=private#session=fragment-secret")
        for secret in ("secret", "private", "fragment-secret"):
            self.assertNotIn(secret, result)
        self.assertIn("access_token=[REDACTED]", result)


if __name__ == "__main__":
    unittest.main()
