import unittest
from hunter350.engine import _automation_prohibited, _cookie_observations, format_scan_digest

class ReconEngineTests(unittest.TestCase):
    def test_detects_policy_ban_on_automated_scanning(self):
        program_policy = "Automated security testing is permitted within scope."
        self.assertTrue(_automation_prohibited("Automated scanning is not permitted.", program_policy))
        self.assertTrue(_automation_prohibited("Do not use automated scanners.", program_policy))
        self.assertTrue(_automation_prohibited("Manual testing only.", program_policy))
        self.assertFalse(_automation_prohibited("Manual testing is permitted.", program_policy))
        self.assertFalse(_automation_prohibited("Testing within scope is permitted.", program_policy))
        self.assertFalse(_automation_prohibited("", program_policy))
        self.assertFalse(_automation_prohibited(
            "Scanners must be configured to not send more than 5 requests per second.",
            program_policy,
        ))

    def test_cookie_posture_does_not_return_cookie_value(self):
        class Headers:
            def get_all(self, name, default=None):
                return ["session=super-secret; Path=/"]
        findings = _cookie_observations(Headers())
        self.assertEqual(len(findings), 1)
        self.assertIn("secure", findings[0])
        self.assertNotIn("super-secret", findings[0])

    def test_digest_labels_observations_as_unconfirmed(self):
        result = {"program": {"name": "Example", "url": "https://hackerone.com/example"},
                  "status": "COMPLETED", "scanned": ["https://example.com/"],
                  "observations": [{"url": "https://example.com/", "status": 200,
                    "observed_at": "now", "elapsed_seconds": 0.1,
                    "observations": [{"type": "header_posture", "detail": "CSP missing", "confidence": "low"}],
                    "scope_reference": "S-1"}]}
        result["observations"][0]["surface_manifest"] = {
            "requests": 2, "endpoints": [{"url": "https://example.com/api/users", "source": "openapi",
            "class_hints": ["authorization"], "query_parameter_names": [], "declared_methods": ["GET"]}],
            "openapi_documents": [{"url": "https://example.com/openapi.json", "paths_discovered": 1}],
        }
        digest = format_scan_digest(result)
        self.assertIn("NOT confirmed vulnerabilities", digest)
        self.assertIn("No HackerOne report was submitted", digest)
        self.assertIn("response bodies are not retained", digest)
        self.assertIn("Candidate API/form routes discovered: 1", digest)
        self.assertIn("no discovered route was requested", digest)

if __name__ == "__main__":
    unittest.main()
