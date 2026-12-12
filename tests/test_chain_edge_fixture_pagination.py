"""Regression tests for resumable chain edge fixture checks."""
import unittest
from unittest.mock import patch

from hunter350.chain_fixture_adapter import run_approved_chain_edge_fixtures


class ChainEdgeFixturePaginationTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
