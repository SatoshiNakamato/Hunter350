import hashlib
import unittest

from hunter350.chain_edge_evidence import assess_chain_edges


class GenericChainEdgeContractTests(unittest.TestCase):
    def test_generic_contract_requires_two_reproductions_and_exact_component_manifest(self):
        artifact = "reproducible synthetic edge evidence"
        edge = {
            "program": "p",
            "from_endpoint": "https://app.example/a",
            "to_endpoint": "https://app.example/b",
            "from_class": "authorization",
            "to_class": "idor",
            "from_scope_reference": "scope-a",
            "to_scope_reference": "scope-a",
            "class_proof_verified": True,
            "independent_reproduction_count": 2,
            "chain_contract": "hunter350.chain-edge.v1",
            "component_manifest": [
                {"endpoint": "https://app.example/a", "class": "authorization",
                 "scope_reference": "scope-a"},
                {"endpoint": "https://app.example/b", "class": "idor",
                 "scope_reference": "scope-a"},
            ],
            "dependency_proven": True,
            "combined_impact_reproduced": True,
            "reproducible": True,
            "evidence_artifact": artifact,
            "evidence_sha256": hashlib.sha256(artifact.encode()).hexdigest(),
            "dependency": "The first control failure enables the second.",
            "combined_impact": "A demonstrated cross-user data access consequence.",
        }
        plans = [{
            "id": "chain-1", "program": "p",
            "components": [
                {"endpoint": "https://app.example/a", "class": "authorization",
                 "scope_reference": "scope-a"},
                {"endpoint": "https://app.example/b", "class": "idor",
                 "scope_reference": "scope-a"},
            ],
        }]
        result = assess_chain_edges(
            {"handle": "p"}, plans,
            [{"evidence_package": {"chain_edge": edge}}],
            component_observations=[],
        )
        self.assertEqual(result["status"], "CHAIN_EDGE_PROVEN")

    def test_generic_contract_rejects_one_reproduction(self):
        artifact = "edge"
        edge = {
            "program": "p", "from_endpoint": "https://app.example/a",
            "to_endpoint": "https://app.example/b", "from_class": "authorization",
            "to_class": "idor", "from_scope_reference": "scope-a",
            "to_scope_reference": "scope-a", "class_proof_verified": True,
            "independent_reproduction_count": 1,
            "chain_contract": "hunter350.chain-edge.v1",
            "component_manifest": [
                {"endpoint": "https://app.example/a", "class": "authorization",
                 "scope_reference": "scope-a"},
                {"endpoint": "https://app.example/b", "class": "idor",
                 "scope_reference": "scope-a"},
            ],
            "dependency_proven": True, "combined_impact_reproduced": True,
            "reproducible": True, "evidence_artifact": artifact,
            "evidence_sha256": hashlib.sha256(artifact.encode()).hexdigest(),
            "dependency": "dependency", "combined_impact": "impact",
        }
        plan = {"id": "c", "program": "p", "components": [
            {"endpoint": "https://app.example/a", "class": "authorization",
             "scope_reference": "scope-a"},
            {"endpoint": "https://app.example/b", "class": "idor",
             "scope_reference": "scope-a"},
        ]}
        result = assess_chain_edges({"handle": "p"}, [plan],
                                    [{"evidence_package": {"chain_edge": edge}}], [])
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")


if __name__ == "__main__":
    unittest.main()
