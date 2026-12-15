"""Regression tests for resumable chain edge fixture checks."""
import os
import unittest
from unittest.mock import patch

from hunter350.chain_fixture_adapter import (
    _component_proofs,
    _proof_artifact_digest,
    run_approved_chain_edge_fixtures,
)


class ChainEdgeFixturePaginationTests(unittest.TestCase):

    def setUp(self):
        self.approval_patcher = patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"})
        self.approval_patcher.start()
        self.addCleanup(self.approval_patcher.stop)
        self.guard_patcher = patch(
            "hunter350.chain_fixture_adapter.ScopeAuthorizationGuard",
            side_effect=lambda *args, **kwargs: type("AllowedGuard", (), {
                "reason": "AUTHORIZED", "__call__": lambda self, **inner: True,
            })(),
        )
        self.guard_patcher.start()
        self.addCleanup(self.guard_patcher.stop)

    def test_missing_component_proofs_is_not_mislabeled_as_policy_block(self):
        program = {"handle": "sample-program", "policy": "scanner only",
                   "research_eligible": True}
        with patch("hunter350.chain_fixture_adapter.automation_policy_status",
                   return_value="AUTOMATED_SCANNING_ALLOWED"):
            result = run_approved_chain_edge_fixtures(program, [], [])
        self.assertEqual(result["status"], "NO_INDEPENDENT_COMPONENT_PROOFS")
        self.assertEqual(result["reason"], "NO_COMPONENT_PROOFS_AVAILABLE")
        self.assertTrue(result["coverage_complete"])

    def test_scanner_only_policy_allows_owned_fixture_post_but_no_target_requests(self):
        from unittest.mock import MagicMock
        program = {"handle": "sample-program", "policy": "automated scanning is allowed",
                   "research_eligible": True}
        components = [
            {"endpoint": "https://example.com/a", "class": "ssrf", "scope_reference": "scope-a"},
            {"endpoint": "https://example.com/b", "class": "open_redirect", "scope_reference": "scope-b"},
        ]
        plan = {"id": "chain-policy", "program": "sample-program", "components": components}
        proofs = [
            {"target_url": row["endpoint"], "class": row["class"],
             "scope_reference": row["scope_reference"], "proof_status": "EVIDENCE_CAPTURED",
             "evidence_package": {"vulnerability_class": row["class"],
                                  "scope_reference": row["scope_reference"]}}
            for row in components
        ]
        scopes = [
            {"id": row["scope_reference"], "attributes": {
                "asset_type": "URL", "asset_identifier": row["endpoint"],
                "eligible_for_submission": True, "instruction": "automated scanning allowed",
                "reference": row["scope_reference"],
            }}
            for row in components
        ]
        response = MagicMock()
        response.__enter__.return_value = response
        response.read.return_value = b"not-json"
        response.status = 500
        opener = MagicMock()
        opener.open.return_value = response
        guard = MagicMock()
        guard.return_value = True
        with patch("hunter350.chain_fixture_adapter.automation_policy_status",
                   return_value="AUTOMATED_SCANNING_ALLOWED"), \
             patch("hunter350.chain_fixture_adapter._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \
             patch("hunter350.chain_fixture_adapter.chain_fixture_readiness",
                   return_value={"ready": True}), \
             patch("hunter350.chain_fixture_adapter.fetch_structured_scopes",
                   return_value=scopes), \
             patch("hunter350.chain_fixture_adapter.url_is_in_scope", return_value=True), \
             patch("hunter350.chain_fixture_adapter._public_host", return_value=True), \
             patch("hunter350.chain_fixture_adapter.ScopeAuthorizationGuard",
                   return_value=guard) as guard_factory, \
             patch("hunter350.chain_fixture_adapter.safe_https_opener",
                   return_value=opener):
            result = run_approved_chain_edge_fixtures(program, [plan], proofs, limit=1)
        self.assertEqual(result["checks_run"], 1)
        self.assertEqual(result["results"][0]["status"], "EDGE_FIXTURE_RESPONSE_REJECTED")
        self.assertEqual(guard.call_count, 2)
        self.assertTrue(all(call.kwargs["required_permission"] == "AUTOMATED_SCANNING_ALLOWED"
                            for call in guard_factory.call_args_list))
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://fixture.example/hunter350/chain-edge")
        self.assertEqual(request.get_method(), "POST")

    def test_component_proofs_without_matching_chain_plan_do_not_report_policy_block(self):
        program = {"handle": "sample-program", "policy": "scanner only",
                   "research_eligible": True}
        proofs = [{
            "target_url": "https://example.com/a", "class": "ssrf",
            "scope_reference": "scope-a", "proof_status": "EVIDENCE_CAPTURED",
            "evidence_package": {"vulnerability_class": "ssrf",
                                 "scope_reference": "scope-a"},
        }]
        with patch("hunter350.chain_fixture_adapter.automation_policy_status",
                   return_value="AUTOMATED_SCANNING_ALLOWED"):
            result = run_approved_chain_edge_fixtures(program, [], proofs)
        self.assertEqual(result["status"], "NO_ELIGIBLE_PROVEN_COMPONENT_PAIRS")
        self.assertTrue(result["coverage_complete"])

    def test_global_approval_env_does_not_gate_live_scope_revalidated_fixture(self):
        program = {"handle": "sample-program", "policy": "automated testing allowed",
                   "research_eligible": True}
        components = [
            {"endpoint": "https://example.com/a", "class": "ssrf", "scope_reference": "scope-a"},
            {"endpoint": "https://example.com/b", "class": "open_redirect", "scope_reference": "scope-b"},
        ]
        plan = {"id": "chain-global-approval", "program": "sample-program",
                "components": components}
        proofs = [
            {"target_url": row["endpoint"], "class": row["class"],
             "scope_reference": row["scope_reference"], "proof_status": "EVIDENCE_CAPTURED",
             "evidence_package": {"vulnerability_class": row["class"],
                                  "scope_reference": row["scope_reference"]}}
            for row in components
        ]
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \\
             patch("hunter350.chain_fixture_adapter.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \\
             patch("hunter350.chain_fixture_adapter._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \\
             patch("hunter350.chain_fixture_adapter.chain_fixture_readiness",
                   return_value={"ready": True}), \\
             patch("hunter350.chain_fixture_adapter.fetch_structured_scopes",
                   return_value=[] ) as scopes:
            result = run_approved_chain_edge_fixtures(program, [plan], proofs)
        self.assertNotEqual(result["status"], "BLOCKED_GLOBAL_AUTOMATION_APPROVAL_DISABLED")
        scopes.assert_called_once_with("sample-program")

    def test_current_authorization_revocation_blocks_fixture_post(self):
        program = {"handle": "sample-program", "policy": "automated testing allowed",
                   "research_eligible": True}
        source_url, target_url = ("https://example.com/api/a",
                                  "https://example.com/api/b")
        plan = {"id": "chain-auth", "program": "sample-program", "components": [
            {"endpoint": source_url, "class": "ssrf", "scope_reference": "scope-a"},
            {"endpoint": target_url, "class": "open_redirect", "scope_reference": "scope-b"},
        ]}
        proofs = [
            {"target_url": source_url, "class": "ssrf", "scope_reference": "scope-a",
             "proof_status": "EVIDENCE_CAPTURED",
             "evidence_package": {"vulnerability_class": "ssrf", "scope_reference": "scope-a"}},
            {"target_url": target_url, "class": "open_redirect", "scope_reference": "scope-b",
             "proof_status": "EVIDENCE_CAPTURED",
             "evidence_package": {"vulnerability_class": "open_redirect", "scope_reference": "scope-b"}},
        ]
        scopes = [
            {"id": "a", "attributes": {"asset_type": "URL",
             "asset_identifier": source_url, "eligible_for_submission": True,
             "instruction": "", "reference": "scope-a"}},
            {"id": "b", "attributes": {"asset_type": "URL",
             "asset_identifier": target_url, "eligible_for_submission": True,
             "instruction": "", "reference": "scope-b"}},
        ]
        denied = type("DeniedGuard", (), {
            "reason": "GLOBAL_AUTOMATION_APPROVAL_DISABLED",
            "__call__": lambda self, **kwargs: False,
        })()
        with patch("hunter350.chain_fixture_adapter.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.chain_fixture_adapter.chain_fixture_readiness",
                   return_value={"ready": True}), \
             patch("hunter350.chain_fixture_adapter._fixture_map",
                   return_value={"service_url": "https://fixture.example"}), \
             patch("hunter350.chain_fixture_adapter.fetch_structured_scopes",
                   return_value=scopes), \
             patch("hunter350.chain_fixture_adapter._public_host", return_value=True), \
             patch("hunter350.chain_fixture_adapter.ScopeAuthorizationGuard",
                   return_value=denied), \
             patch("hunter350.chain_fixture_adapter.safe_https_opener") as opener:
            result = run_approved_chain_edge_fixtures(program, [plan], proofs, limit=1)
        self.assertEqual(result["checks_run"], 0)
        self.assertEqual(result["results"][0]["status"], "BLOCKED_AUTHORIZATION")
        opener.assert_not_called()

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
        program = {"handle": "sample-program", "policy": "allowed", "research_eligible": True}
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
        self.assertTrue(third["cycle_complete"])
        self.assertFalse(third["coverage_complete"])
        self.assertEqual(first["checks_run"], 0)


    def test_chain_fixture_scope_recheck_accepts_submission_eligible_vdp_assets(self):
        from unittest.mock import MagicMock
        program = {"handle": "sample-program", "policy": "automated testing allowed", "research_eligible": True}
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
