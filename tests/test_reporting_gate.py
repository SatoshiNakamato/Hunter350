import unittest

from hunter350.reporting import ReportError, validate_case


def valid_case():
    finding = {
        "id": "F-1",
        "title": "Unauthorized access to synthetic private record",
        "category": "Broken access control",
        "description": "A controlled test request crossed an authorization boundary.",
        "severity": "High",
        "observed_at": "2026-12-11T00:00:00Z",
        "target_url": "https://app.example.test/api/records/test-marker",
        "scope_url": "https://hackerone.com/example",
        "scope_authorized": True,
        "policy_allows_testing": True,
        "non_destructive": True,
        "reproducible": True,
        "actual_security_failure": True,
        "impact_demonstrated": True,
        "researcher_controlled_data": True,
        "alternative_explanations_checked": True,
        "impact_statement": "A private synthetic record was disclosed across an authorization boundary.",
        "severity_rationale": "Mapped to the program's published impact rubric.",
        "limitations": "Only the tested endpoint and synthetic resource were verified.",
        "reproduction_steps": ["Create synthetic record", "Repeat scoped request", "Observe disclosure"],
        "impact": ["Private test record is readable outside its intended boundary."],
        "evidence": [{"label": "Redacted response", "content": "HTTP 200; synthetic marker present"}],
    }
    return {"program": {"name": "Example", "url": "https://hackerone.com/example"}, "findings": [finding]}


class ReportingGateTests(unittest.TestCase):
    def test_complete_impact_evidence_passes(self):
        self.assertEqual(len(validate_case(valid_case())), 1)

    def test_banner_or_header_only_cannot_pass(self):
        case = valid_case()
        f = case["findings"][0]
        f["actual_security_failure"] = False
        f["impact_demonstrated"] = False
        with self.assertRaisesRegex(ReportError, "actual_security_failure"):
            validate_case(case)

    def test_missing_policy_authorization_blocks_report(self):
        case = valid_case()
        case["findings"][0]["policy_allows_testing"] = False
        with self.assertRaisesRegex(ReportError, "policy_allows_testing"):
            validate_case(case)

    def test_no_researcher_controlled_evidence_blocks_report(self):
        case = valid_case()
        case["findings"][0]["researcher_controlled_data"] = False
        with self.assertRaisesRegex(ReportError, "researcher_controlled_data"):
            validate_case(case)


if __name__ == "__main__":
    unittest.main()
