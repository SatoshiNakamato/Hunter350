"""Regression tests for trusted, scope-bound live chain proof."""
import hashlib
import unittest

from hunter350.chain_edge_evidence import assess_chain_edges
from hunter350.live_proof_registry import (
    LIVE_PROOF_ADAPTERS, live_adapter_catalog, trusted_live_adapter,
)


class LiveProofRegistryTests(unittest.TestCase):
    def test_capability_audit_reports_real_wordlist_and_nuclei_state(self):
        from hunter350.capability_audit import build_capability_snapshot
        snapshot = build_capability_snapshot()
        self.assertGreater(snapshot["active_discovery"]["wordlist_entries"], 10000)
        self.assertEqual(snapshot["active_discovery"]["page_size"], 100)
        self.assertTrue(snapshot["active_discovery"]["persistent_resume"])
        self.assertTrue(snapshot["nuclei"]["dast_fuzzing_enabled"])
        self.assertTrue(snapshot["nuclei"]["oast_uses_researcher_owned_server_only"])
        self.assertFalse(snapshot["nuclei"]["matches_are_report_proof"])

    def test_only_explicit_adapter_class_pairs_are_trusted(self):
        self.assertTrue(trusted_live_adapter("owned_callback_ssrf.v1", "ssrf"))
        self.assertTrue(trusted_live_adapter("isolated_browser_dom_canary.v1", "xss"))
        self.assertFalse(trusted_live_adapter("owned_callback_ssrf.v1", "xss"))
        self.assertFalse(trusted_live_adapter("approved_class_fixture.v1", "ssrf"))
        self.assertFalse(trusted_live_adapter("unknown.v1", "authorization"))

    def test_catalog_does_not_claim_runtime_readiness_or_proof(self):
        catalog = live_adapter_catalog()
        self.assertEqual(set(catalog), set(LIVE_PROOF_ADAPTERS))
        self.assertTrue(all(row["registration_status"] == "TRUSTED_ADAPTER_IMPLEMENTATION"
                            for row in catalog.values()))
        self.assertNotIn("runtime_ready", next(iter(catalog.values())))


class LiveChainEdgeProofTests(unittest.TestCase):
    def _inputs(self, *, source_scope="scope-a", target_scope="scope-b",
                source_adapter="owned_callback_ssrf.v1"):
        program = {"handle": "sample-program"}
        plans = [{
            "id": "multi-hop-plan", "program": "sample-program",
            "components": [
                {"endpoint": "https://app.example.test/fetch", "class": "ssrf",
                 "scope_reference": "scope-a"},
                {"endpoint": "https://app.example.test/redirect", "class": "xss",
                 "scope_reference": "scope-b"},
            ],
        }]
        observations = [{
            "proof_status": "EVIDENCE_CAPTURED", "proof_adapter": source_adapter,
            "scope_reference": source_scope, "target_url": "https://app.example.test/fetch",
            "evidence_package": {
                "target": "https://app.example.test/fetch", "vulnerability_class": "ssrf",
                "scope_reference": source_scope, "proof_adapter": source_adapter,
            },
        }, {
            "proof_status": "EVIDENCE_CAPTURED", "proof_adapter": "isolated_browser_dom_canary.v1",
            "scope_reference": target_scope, "target_url": "https://app.example.test/redirect",
            "evidence_package": {
                "target": "https://app.example.test/redirect", "vulnerability_class": "xss",
                "scope_reference": target_scope, "proof_adapter": "isolated_browser_dom_canary.v1",
            },
        }]
        edge_artifact = "independent-live-edge-reproduction"
        edge = {
            "program": "sample-program",
            "from_endpoint": "https://app.example.test/fetch",
            "to_endpoint": "https://app.example.test/redirect",
            "from_class": "ssrf", "to_class": "xss",
            "from_scope_reference": source_scope, "to_scope_reference": target_scope,
            "dependency_proven": True, "combined_impact_reproduced": True,
            "reproducible": True, "dependency": "The first component invokes the second endpoint.",
            "combined_impact": "The combined path crosses the documented security boundary.",
            "evidence_artifact": edge_artifact,
            "evidence_sha256": hashlib.sha256(edge_artifact.encode()).hexdigest(),
        }
        edge_rows = [{
            "proof_status": "EVIDENCE_CAPTURED",
            "evidence_package": {"chain_edge": edge},
        }]
        return program, plans, edge_rows, observations

    def test_edge_requires_independent_registered_live_component_proofs(self):
        program, plans, edges, components = self._inputs()
        result = assess_chain_edges(program, plans, edges, components)
        self.assertEqual(result["status"], "CHAIN_EDGE_PROVEN")
        self.assertEqual(len(result["proven_edges"]), 1)

    def test_fixture_only_components_cannot_prove_live_edge(self):
        program, plans, edges, components = self._inputs()
        components[0]["fixture_only"] = True
        result = assess_chain_edges(program, plans, edges, components)
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")
        self.assertEqual(result["proven_edges"], [])

    def test_scope_reference_is_part_of_component_proof_identity(self):
        program, plans, edges, components = self._inputs(source_scope="stale-scope")
        result = assess_chain_edges(program, plans, edges, components)
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")
        self.assertEqual(result["proven_edges"], [])

    def test_unregistered_adapter_cannot_supply_component_proof(self):
        program, plans, edges, components = self._inputs(source_adapter="approved_class_fixture.v1")
        result = assess_chain_edges(program, plans, edges, components)
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")
        self.assertEqual(result["proven_edges"], [])


if __name__ == "__main__":
    unittest.main()
