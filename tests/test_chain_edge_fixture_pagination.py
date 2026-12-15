"""Regression tests for resumable chain edge fixture checks."""
import unittest
from unittest.mock import patch

from hunter350.chain_fixture_adapter import (
    _component_proofs,
    _proof_artifact_digest,
    run_approved_chain_edge_fixtures,
)


class ChainEdgeFixturePaginationTests(unittest.TestCase):

    def test_persisted_hash_only_component_proofs_join_to_chain_components(self):
        digest = "a" * 64
        rows = [{
            "target_url": "https://example.com/api/users",
            "class": "authorization",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "fixture_only": False,
            "evidence_package": {
                "target": "https://example.com/api/users",
                "validator": "owned_synthetic_authorization",
                "scope_reference": "scope-a",
                "evidence_artifact_sha256": digest,
            },
        }]
        proofs = _component_proofs(rows)
        package = proofs[("https://example.com/api/users", "authorization", "scope-a")]
        self.assertEqual(_proof_artifact_digest(package), digest)
        self.assertNotIn("evidence_artifact", package)

    def test_generic_vulnerability_class_is_retained_for_dynamic_edge_contract(self):
        rows = [{
            "target_url": "https://example.com/api/import",
            "class": "deserialization",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "fixture_only": False,
            "evidence_package": {
                "vulnerability_class": "deserialization",
                "scope_reference": "scope-a",
                "evidence_artifact_sha256": "b" * 64,
            },
        }]
        proofs = _component_proofs(rows)
        self.assertIn(
            ("https://example.com/api/import", "deserialization", "scope-a"),
            proofs,
        )

    def test_all_candidate_edges_resume_across_fixture_pages(self):
        program = {"handle": "sample-program", "policy": "allowed"}
        components = [{
            "endpoint": f"https://example.com/api/resource-{index}",
            "scope_reference": "scope-a", "class": "authorization",
        } for index in range(5)]
        plans = [{"id": "chain-page-1", "program": "sample-program",
                  "components": components}]
        proofs = [{
            "target_url": row["endpoint"],
            "class": "authorization",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "fixture_only": False,
            "evidence_package": {
                "validator": "authorization",
                "scope_reference": "scope-a",
                "evidence_artifact": "independent-component-artifact",
            },
        } for row in components]
        patches = [
            patch("hunter350.chain_fixture_adapter.automation_policy_status",
                  return_value="AUTOMATION_ALLOWED"),
            patch("hunter350.chain_fixture_adapter.chain_fixture_readiness",
                  return_value={"ready": True, "status": "READY"}),
            patch("hunter350.chain_fixture_adapter._fixture_map",
                  return_value={"service_url": "https://fixture.example"}),
            patch("hunter350.chain_fixture_adapter.fetch_structured_scopes",
                  return_value=[]),
            patch("hunter350.chain_fixture_adapter._public_host", return_value=True),
        ]
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            first = run_approved_chain_edge_fixtures(
                program, plans, proofs, limit=4,
            )
            second = run_approved_chain_edge_fixtures(
                program, plans, proofs, limit=4,
                start_offset=first["next_offset"],
                cursor_digest=first["inventory_digest"],
            )
            third = run_approved_chain_edge_fixtures(
                program, plans, proofs, limit=4,
                start_offset=second["next_offset"],
                cursor_digest=second["inventory_digest"],
            )

        self.assertEqual(first["candidate_edges"], 10)
        self.assertEqual(first["processed_edges"], 4)
        self.assertFalse(first["coverage_complete"])
        self.assertEqual(second["processed_edges"], 4)
        self.assertFalse(second["coverage_complete"])
        self.assertEqual(third["processed_edges"], 2)
        self.assertTrue(third["coverage_complete"])
        self.assertEqual(first["checks_run"], 0)


    def test_chain_fixture_scope_recheck_accepts_submission_eligible_vdp_assets(self):
        from unittest.mock import MagicMock
        program = {"handle": "sample-program", "policy": "automated testing allowed"}
        source_url = "https://example.com/api/fetch"
        target_url = "https://example.com/api/redirect"
        scopes = [
            {"id": "scope-a", "attributes": {"asset_type": "URL",
             "asset_identifier": "https://example.com/api/fetch",
             "eligible_for_submission": True, "eligible_for_bounty": False,
             "instruction": "", "reference": "scope-a"}},
            {"id": "scope-b", "attributes": {"asset_type": "URL",
             "asset_identifier": "https://example.com/api/redirect",
             "eligible_for_submission": True, "eligible_for_bounty": False,
             "instruction": "", "reference": "scope-b"}},
        ]
        plan = {"id": "vdp-chain", "program": "sample-program", "components": [
            {"endpoint": source_url, "class": "ssrf", "scope_reference": "scope-a"},
            {"endpoint": target_url, "class": "open_redirect", "scope_reference": "scope-b"},
        ]}
        proofs = [
            {"target_url": source_url, "class": "ssrf", "scope_reference": "scope-a",
             "proof_status": "EVIDENCE_CAPTURED", "fixture_only": False,
             "evidence_package": {"vulnerability_class": "ssrf", "scope_reference": "scope-a",
                                  "evidence_artifact_sha256": "a" * 64}},
            {"target_url": target_url, "class": "open_redirect", "scope_reference": "scope-b",
             "proof_status": "EVIDENCE_CAPTURED", "fixture_only": False,
             "evidence_package": {"vulnerability_class": "open_redirect", "scope_reference": "scope-b",
                                  "evidence_artifact_sha256": "b" * 64}},
        ]
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b"not-json"
        response.status = 500
        opener = MagicMock()
        opener.open.return_value = response
        with patch("hunter350.chain_fixture_adapter.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.chain_fixture_adapter.chain_fixture_readiness",
                   return_value={"ready": True}), \
             patch("hunter350.chain_fixture_adapter._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \
             patch("hunter350.chain_fixture_adapter.fetch_structured_scopes",
                   return_value=scopes), \
             patch("hunter350.chain_fixture_adapter._public_host", return_value=True), \
             patch("hunter350.chain_fixture_adapter.safe_https_opener", return_value=opener):
            result = run_approved_chain_edge_fixtures(program, [plan], proofs, limit=1)
        self.assertEqual(result["checks_run"], 1)
        self.assertTrue(any(row.get("status") == "EDGE_FIXTURE_RESPONSE_REJECTED"
                            for row in result["results"]))
if __name__ == "__main__":
    unittest.main()
