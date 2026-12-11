import unittest

from hunter350.vulnerability_chaining import discover_chains


def finding(identifier):
    return {
        "id": identifier, "program": "demo", "target": "https://app.example.test/api/" + identifier,
        "impact_type": "sensitive_data_exposure", "scope_confirmed": True,
        "policy_allows_test": True, "reproducible": True, "actual_security_failure": True,
        "demonstrated_impact": True, "researcher_controlled_data": True,
        "evidence_artifact": "component-" + identifier,
        "impact_statement": "Synthetic data boundary failure reproduced.",
        "reproduction_steps": "Repeat with researcher-owned accounts.",
    }


def edge(**extra):
    item = {
        "source": "A", "target": "B", "dependency_proven": True, "reproducible": True,
        "combined_impact": "The first issue enables the second and produces a larger demonstrated impact.",
        "evidence_artifact": "combined-chain-proof",
    }
    item.update(extra)
    return item


def severity_evidence():
    return {
        "scope_confirmed": True, "policy_allows_test": True, "reproducible": True,
        "actual_security_failure": True, "demonstrated_impact": True,
        "researcher_controlled_data": True, "alternative_explanations_checked": True,
        "evidence_artifact": "combined-impact-proof",
        "impact_statement": "Combined impact was reproduced using synthetic researcher-owned data.",
        "reproduction_steps": "Repeat both components and verify the combined security consequence.",
    }


class ChainSeverityTests(unittest.TestCase):
    def test_chain_is_unrated_without_combined_impact_proof(self):
        result = discover_chains([finding("A"), finding("B")], [edge()])
        self.assertEqual(result[0]["combined_severity"], "unrated")
        self.assertEqual(result[0]["severity_status"], "UNRATED_PENDING_COMBINED_IMPACT_EVIDENCE")

    def test_program_rubric_severity_requires_complete_combined_evidence(self):
        result = discover_chains([finding("A"), finding("B")], [edge(
            combined_severity="high", severity_rationale="Matches the program's high-impact criterion.",
            severity_evidence=severity_evidence(),
        )])
        self.assertEqual(result[0]["combined_severity"], "high")
        self.assertIn("VERIFIED", result[0]["severity_status"])

    def test_claimed_critical_without_proof_cannot_upgrade_chain(self):
        result = discover_chains([finding("A"), finding("B")], [edge(
            combined_severity="critical", severity_rationale="Claimed critical impact.",
            severity_evidence={"scope_confirmed": True},
        )])
        self.assertEqual(result[0]["combined_severity"], "unrated")

    def test_unknown_severity_cannot_upgrade_chain(self):
        result = discover_chains([finding("A"), finding("B")], [edge(
            combined_severity="urgent", severity_rationale="Not a supported program severity.",
            severity_evidence=severity_evidence(),
        )])
        self.assertEqual(result[0]["combined_severity"], "unrated")


if __name__ == "__main__":
    unittest.main()
