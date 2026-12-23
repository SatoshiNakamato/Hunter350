"""Regression coverage for central report redaction."""

import unittest

from hunter350.poc_report import score_report_quality
from hunter350.reporting import ReportError, https_url, redact, render_report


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


    def test_render_report_redacts_all_fields_and_uses_dynamic_evidence_fence(self):
        case = {
            "program": {"name": "Program", "url": "https://hackerone.example/program"},
            "generated_at": "2026-12-23",
            "findings": [{
                "id": "F-1",
                "title": "Finding sk_live_" + "a" * 24,
                "category": "authorization",
                "description": "api_key=description-secret",
                "severity": "high",
                "observed_at": "2026-12-23T00:00:00Z",
                "target_url": "https://app.example.test/api?access_token=query-secret",
                "scope_url": "https://hackerone.example/program?session=scope-secret",
                "scope_authorized": True,
                "policy_allows_testing": True,
                "non_destructive": True,
                "reproducible": True,
                "actual_security_failure": True,
                "impact_demonstrated": True,
                "researcher_controlled_data": True,
                "alternative_explanations_checked": True,
                "reproduction_steps": ["password=step-secret"],
                "impact": ["Cookie: impact-secret"],
                "impact_statement": "Authorization: Basic impact-statement-secret",
                "evidence": [{"label": "capture", "content": "before ~~~~ after token=body-secret"}],
                "severity_rationale": "sk_live_" + "b" * 24,
                "limitations": "refresh_token=limitation-secret",
            }],
        }
        rendered = render_report(case)
        for secret in (
            "description-secret", "query-secret", "scope-secret", "step-secret",
            "impact-secret", "impact-statement-secret", "body-secret",
            "limitation-secret", "sk_live_" + "a" * 24, "sk_live_" + "b" * 24,
        ):
            self.assertNotIn(secret, rendered)
        self.assertIn("~~~~~text", rendered)
        self.assertIn("https://app.example.test/api", rendered)
        self.assertNotIn("access_token", rendered)

    def test_poc_report_completeness_rubric_maximum_is_100(self):
        package = {
            "title": "Title", "scope_reference": "scope-a",
            "technical_details": "Details", "preconditions": ["Precondition"],
            "reproduction_steps": ["Step"], "request_examples": ["GET /"],
            "expected_behavior": "Expected", "observed_behavior": "Observed",
            "root_cause_explanation": "Root cause", "remediation": "Fix",
            "regression_tests": ["Regression"], "severity_rationale": "Rationale",
            "artifacts": [{"label": "capture"}],
            "evidence": {
                "reproduction_steps": ["Step"], "expected_behavior": "Expected",
                "observed_behavior": "Observed", "impact_statement": "Impact",
            },
        }
        self.assertEqual(score_report_quality(package)["score"], 100)

    def test_report_urls_reject_empty_userinfo_and_nonstandard_ports(self):
        for value in (
            "https://@example.test/",
            "https://example.test:8443/",
            "https://example.test:0/",
        ):
            with self.subTest(value=value), self.assertRaises(ReportError):
                https_url(value, "target_url")


if __name__ == "__main__":
    unittest.main()
