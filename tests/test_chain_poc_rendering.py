"""Regression tests for explicit dependency evidence in chained PoC reports."""
import unittest
from types import SimpleNamespace

from hunter350.poc_report import render_poc_report
from hunter350.class_proof_contracts import validate_class_proof


class ChainPoCRenderingTests(unittest.TestCase):
    def setUp(self):
        self.result = SimpleNamespace(
            validator="ssrf_open_redirect_chain",
            impact_type="ssrf",
            priority=75,
            status="VALIDATED_FOR_MANUAL_REVIEW",
        )

    def _package(self, *, proven=True):
        return {
            "title": "SSRF through an in-scope open redirect",
            "program": "sample-program",
            "target": "https://fetcher.example.test/fetch",
            "scope_reference": "scope-fetcher",
            "evidence": {
                "scope_confirmed": True,
                "policy_allows_test": True,
                "researcher_controlled_data": True,
                "reproducible": proven,
                "impact_statement": "Two unique callback tokens were observed.",
                "evidence_artifact": "two independent callback matches",
                "reproduction_steps": ["Run the bounded controlled test twice."],
            },
            "chain_evidence": {
                "proof_status": (
                    "DEPENDENCY_AND_COMBINED_IMPACT_REPRODUCED"
                    if proven else "NOT_PROVEN"
                ),
                "dependency_proven": proven,
                "dependency": "The fetcher requested the scoped redirector.",
                "components": [
                    {"class": "ssrf", "target": "https://fetcher.example.test/fetch",
                     "scope_reference": "scope-fetcher"},
                    {"class": "open_redirect", "target": "https://redirect.example.test/out",
                     "scope_reference": "scope-redirect"},
                ],
                "combined_impact_reproduced": proven,
                "combined_impact": "The server-side fetch reached the owned callback via the redirector.",
                "evidence_artifact": "Two independent tokens matched at the owned verifier.",
            },
        }

    def test_proven_chain_report_contains_both_components_and_dependency_artifact(self):
        report = render_poc_report(self._package(), self.result)
        self.assertIn("Chained impact and dependency proof", report)
        self.assertIn("**Dependency demonstrated:** Yes", report)
        self.assertIn("**Combined impact reproduced:** Yes", report)
        self.assertIn("scope-fetcher", report)
        self.assertIn("scope-redirect", report)
        self.assertIn("Two independent tokens matched", report)

    def test_unproven_chain_is_never_rendered_as_proven(self):
        report = render_poc_report(self._package(proven=False), self.result)
        self.assertIn("**Edge status:** NOT_PROVEN", report)
        self.assertIn("**Dependency demonstrated:** No", report)
        self.assertIn("**Combined impact reproduced:** No", report)

    def _chain_proof(self, independent_matches=2):
        return {
            "callback_event_count": 2,
            "independent_token_matches": independent_matches,
            "callback_token_sha256": "a" * 64,
            "redirector_scope_reference": "scope-redirect",
            "redirector_dependency_verified": True,
            "combined_impact_reproduced": True,
            "researcher_callback_owned": True,
            "local_file_read": False,
            "internal_network_access": False,
            "third_party_data_accessed": False,
        }

    def test_chain_contract_requires_two_independent_token_matches(self):
        passed = validate_class_proof(
            "ssrf_open_redirect_chain", self._chain_proof(2)
        )
        self.assertTrue(passed["qualified"], passed)

        partial = validate_class_proof(
            "ssrf_open_redirect_chain", self._chain_proof(1)
        )
        self.assertFalse(partial["qualified"])
        self.assertIn("independent_token_matches:must_equal_two", partial["invalid"])


if __name__ == "__main__":
    unittest.main()
