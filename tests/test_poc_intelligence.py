import unittest
from pathlib import Path

from hunter350 import poc_intelligence as poc


class PocIntelligenceTests(unittest.TestCase):
    def test_only_allowlisted_https_sources_are_accepted(self):
        self.assertTrue(poc._safe_public_url("https://bugcrowd.com/disclosures/806055"))
        self.assertFalse(poc._safe_public_url("http://bugcrowd.com/disclosures/806055"))
        self.assertFalse(poc._safe_public_url("https://evil.example/reports/806055"))
        self.assertFalse(poc._safe_public_url("https://bugcrowd.com/disclosures/806055?token=x"))

    def test_classification_extracts_methodology_without_replayable_payloads(self):
        result = poc._classify("IDOR: two accounts, attacker account and victim account; compare object access.")
        self.assertIn("idor_bola", result["vulnerability_classes"])
        self.assertTrue(result["methodology_signals"]["two_account_comparison"])

    def test_daily_refresh_reports_next_retry_without_refetching(self):
        import json
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "poc-intelligence.json"
            state = Path(directory) / "poc-intelligence.state.json"
            state.write_text(json.dumps({
                "last_attempt_at": poc.datetime.now(poc.UTC).isoformat(),
                "source_statuses": {},
            }), encoding="utf-8")
            with patch.object(poc, "STORE_PATH", store), \
                 patch.object(poc, "_state_path", return_value=state), \
                 patch.object(poc, "_seed_urls", return_value=()), \
                 patch.object(poc, "ingest_public_report") as ingest:
                result = poc.refresh_public_poc_intelligence()
            ingest.assert_not_called()
            self.assertEqual(result["status"], "DAILY_REFRESH_NOT_DUE")
            self.assertGreater(result["retry_in_seconds"], 0)

    def test_redaction_removes_secrets_and_urls(self):
        text = poc._redact("Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456 https://example.com/path?token=secret")
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz123456", text)
        self.assertNotIn("https://example.com", text)

    def test_source_seed_contains_independent_external_learning_sources(self):
        self.assertIn("https://portswigger.net/web-security/access-control/idor", poc.SEED_REPORTS)
        urls = poc._seed_urls()
        self.assertIn("https://portswigger.net/web-security/access-control/idor", urls)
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
    def test_payload_source_registry_pins_upstream_commits(self):
        import json
        registry = json.loads(Path("resources/payloads/upstream_sources.json").read_text())
        pinned = {row["id"]: row.get("commit", "") for row in registry["sources"]}
        for source_id in ("owasp-hunting", "payloads-all-the-things", "seclists", "fuzzdb"):
            self.assertRegex(pinned[source_id], r"^[0-9a-f]{40}$")
        urls = poc._seed_urls()
        self.assertTrue(any("584cde3844d341e73cb7387e0eba73275d15d6d1" in url for url in urls))
        self.assertTrue(any("e404f83fa710db87a0972d6a404c3a66485fc97f" in url for url in urls))
    def test_malformed_json_state_shape_does_not_crash_refresh(self):
        import json
        import tempfile
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "poc-intelligence.json"
            state = Path(directory) / "poc-intelligence.state.json"
            state.write_text(json.dumps(["legacy", "wrong-shape"]), encoding="utf-8")
            with patch.object(poc, "STORE_PATH", store), \
                 patch.object(poc, "_state_path", return_value=state), \
                 patch.object(poc, "_seed_urls", return_value=("https://portswigger.net/web-security/ssrf",)), \
                 patch.object(poc, "ingest_public_report", return_value={
                     "status": "INGESTED", "source_url": "https://portswigger.net/web-security/ssrf",
                     "vulnerability_classes": ["ssrf"],
                 }):
                result = poc.refresh_public_poc_intelligence(force=True)
            self.assertEqual(result["status"], "COMPLETED")
            self.assertEqual(result["sources_checked"], 1)
            persisted = json.loads(state.read_text(encoding="utf-8"))
            self.assertEqual(persisted["source_statuses"][
                "https://portswigger.net/web-security/ssrf"
            ], "INGESTED")


if __name__ == "__main__":
    unittest.main()
