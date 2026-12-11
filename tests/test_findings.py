import unittest
from hunter350.reporting import ReportError, render_report, redact


def sample_case():
    f = {
        "title": "Controlled test resource access control failure",
        "category": "Broken access control",
        "target_url": "https://api.example.com/test-resource",
        "scope_url": "https://hackerone.com/example",
        "description": "Observed behavior using a researcher-owned test resource.",
        "severity": "High", "severity_rationale": "Map demonstrated impact to the program rubric.",
        "observed_at": "2026-12-11T10:00:00Z", "scope_authorized": True,
        "policy_allows_testing": True, "non_destructive": True,
        "reproducible": True, "actual_security_failure": True,
        "impact_demonstrated": True, "researcher_controlled_data": True,
        "alternative_explanations_checked": True,
        "impact_statement": "A controlled test resource crossed its intended access boundary.",
        "reproduction_steps": ["Sign in with researcher-owned account.", "Request the seeded test resource.", "Record the response."],
        "impact": ["Access to a researcher-owned test resource was demonstrated."],
        "evidence": [{"label": "Response", "content": "HTTP/1.1 200 OK\\nContent-Type: application/json"}],
        "references": [{"title": "Endpoint", "url": "https://api.example.com/test-resource"}],
        "limitations": "No third-party data accessed."
    }
    return {"program": {"name": "Example", "url": "https://hackerone.com/example"},
            "findings": [{"id": "F-001", **f, "related_ids": ["F-002"]},
                         {"id": "F-002", **{**f, "title": "Secondary weakness"}, "related_ids": ["F-001"]}],
            "chain_assessment": "Two findings are related; no chain has been proven."}


class FindingReportTests(unittest.TestCase):
    def test_related_findings_are_not_mislabeled_as_a_chain(self):
        report = render_report(sample_case())
        self.assertIn("Reproduction / PoC steps", report)
        self.assertIn("Related findings — chain not established", report)
        self.assertIn("NOT SUBMITTED", report)

    def test_demonstrated_chain_requires_end_to_end_evidence(self):
        case = sample_case()
        case["chain_edges"] = [{"from": "F-001", "to": "F-002",
                                "dependency": "Controlled proof of dependency",
                                "demonstrated": True}]
        case["chain_impact_demonstrated"] = True
        with self.assertRaises(ReportError):
            render_report(case)

    def test_renders_chain_only_with_demonstrated_dependencies_and_evidence(self):
        case = sample_case()
        case["chain_edges"] = [{"from": "F-001", "to": "F-002",
                                "dependency": "Controlled proof of dependency",
                                "demonstrated": True}]
        case["chain_impact_demonstrated"] = True
        case["chain_assessment"] = "Both issues combine to expose the controlled synthetic record."
        case["chain_evidence"] = [{"label": "End-to-end proof", "content": "Synthetic Account B marker reached through tested dependency."}]
        report = render_report(case)
        self.assertIn("Demonstrated vulnerability chain", report)
        self.assertIn("F-001 → F-002", report)

    def test_requires_demonstrated_impact(self):
        case = sample_case()
        case["findings"][0]["impact_demonstrated"] = False
        with self.assertRaises(ReportError):
            render_report(case)

    def test_requires_authorized_scope(self):
        case = sample_case()
        case["findings"][0]["scope_authorized"] = False
        with self.assertRaises(ReportError):
            render_report(case)

    def test_redacts_secrets(self):
        cleaned = redact("Authorization: Bearer abc123\\nCookie: session=secret\\napi_key=secret")
        self.assertNotIn("abc123", cleaned)
        self.assertNotIn("session=secret", cleaned)
        self.assertNotIn("api_key=secret", cleaned)

    def test_rejects_unknown_related_id(self):
        case = sample_case()
        case["findings"][0]["related_ids"] = ["MISSING"]
        with self.assertRaises(ReportError):
            render_report(case)


if __name__ == "__main__":
    unittest.main()
