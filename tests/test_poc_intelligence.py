import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from hunter350 import poc_intelligence as poc

class PocIntelligenceTests(unittest.TestCase):
    def test_only_allowlisted_https_sources_are_accepted(self):
        self.assertTrue(poc._safe_public_url("https://hackerone.com/reports/806055"))
        self.assertFalse(poc._safe_public_url("http://hackerone.com/reports/806055"))
        self.assertFalse(poc._safe_public_url("https://evil.example/reports/806055"))
        self.assertFalse(poc._safe_public_url("https://hackerone.com/reports/806055?token=x"))

    def test_classification_extracts_methodology_without_replayable_payloads(self):
        result = poc._classify("IDOR: two accounts, attacker account and victim account; compare object access.")
        self.assertIn("idor_bola", result["vulnerability_classes"])
        self.assertTrue(result["methodology_signals"]["two_account_comparison"])

    def test_redaction_removes_secrets_and_urls(self):
        text = poc._redact("Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456 https://example.com/path?token=secret")
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123456", text)
        self.assertNotIn("https://example.com", text)

    def test_source_seed_contains_user_report_and_external_learning_sources(self):
        self.assertIn("https://hackerone.com/reports/806055", poc.SEED_REPORTS)
        urls = poc._seed_urls()
        self.assertIn("https://hackerone.com/reports/806055", urls)
        self.assertTrue(any("portswigger.net" in url for url in urls))
        self.assertTrue(any("owasp.org" in url for url in urls))
        self.assertTrue(any("OWASP-Hunting" in url for url in urls))
        self.assertTrue(any("PayloadsAllTheThings" in url for url in urls))

    def test_safe_reference_summary_omits_executable_examples(self):
        summary = poc._safe_reference_summary(
            "OWASP methodology explains the issue. ```bash\\nrm -rf /\\n``` "
            "Use a safe test. `{{7*7}}` https://example.com/path"
        )
        self.assertIn("OWASP methodology", summary)
        self.assertIn("Use a safe test", summary)
        self.assertNotIn("rm -rf", summary)
        self.assertNotIn("{{7*7}}", summary)
        self.assertNotIn("https://example.com", summary)
if __name__ == "__main__":
    unittest.main()
