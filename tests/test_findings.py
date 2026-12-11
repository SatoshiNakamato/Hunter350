import unittest
from hunter350.reporting import FindingError, render_report, sanitize_evidence

def sample_case():
    f = {
        "title": "Controlled test resource access control failure",
        "category": "Broken access control",
        "target_url": "https://api.example.com/test-resource",
        "scope_url": "https://hackerone.com/example",
        "description": "Observed behavior using a researcher-owned test resource.",
        "severity": "High", "severity_rationale": "Map demonstrated impact to the program rubric.",
        "observed_at": "2026-12-11T10:00:00Z", "scope_authorized": True,
        "non_destructive": True, "impact_demonstrated": True,
        "reproduction_steps": ["Sign in with researcher-owned account.", "Request the seeded test resource.", "Record the response."],
        "impact": ["Access to a researcher-owned test resource was demonstrated."],
        "evidence": [{"label": "Response", "content": "HTTP/1.1 200 OK\\nContent-Type: application/json"}],
        "references": [{"title": "Endpoint", "url": "https://api.example.com/test-resource"}],
        "limitations": "No third-party data accessed."
    }
    return {"program": {"name": "Example", "url": "https://hackerone.com/example"},
            "findings": [{"id": "F-001", **f, "related_ids": ["F-002"]},
                         {"id": "F-002", **{**f, "title": "Secondary weakness"}, "related_ids": ["F-001"]}],
            "chain_assessment": "Two weaknesses were linked in a controlled test."}

class FindingReportTests(unittest.TestCase):
    def test_renders_chain_and_manual_only_notice(self):
        report = render_report(sample_case())
        self.assertIn("Reproduction / PoC steps", report)
        self.assertIn("Combined chain assessment", report)
        self.assertIn("NOT SUBMITTED", report)
        self.assertIn("F-002", report)
    def test_requires_demonstrated_impact(self):
        case = sample_case()
        case["findings"][0]["impact_demonstrated"] = False
        with self.assertRaises(FindingError):
            render_report(case)
    def test_requires_authorized_scope(self):
        case = sample_case()
        case["findings"][0]["scope_authorized"] = False
        with self.assertRaises(FindingError):
            render_report(case)
    def test_redacts_secrets(self):
        cleaned = sanitize_evidence("Authorization: Bearer abc123\\nCookie: session=secret\\napi_key=secret")
        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("session=secret", cleaned)
        self.assertNotIn("api_key=secret", cleaned)
    def test_rejects_unknown_related_id(self):
        case = sample_case()
        case["findings"][0]["related_ids"] = ["MISSING"]
        with self.assertRaises(FindingError):
            render_report(case)

if __name__ == "__main__":
    unittest.main()
