"""Controlled end-to-end production proof, persistence, chain, and report-gate flow."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from hunter350.autonomous_validation import run_autonomous_live_checks
from hunter350.chain_edge_evidence import assess_chain_edges
from hunter350.evidence_pipeline import process_live_evidence_results
from hunter350.evidence_provenance import verify_provenance
from hunter350.scope import ScopedAsset
from hunter350.ssrf_validation import run_ssrf_plan


class RegisteredChainPipelineE2ETests(unittest.TestCase):
    def test_discovery_to_adapter_to_durable_evidence_to_chain_to_gate(self):
        handle = "pipeline-demo"
        domain = "app.example.test"
        source_url = f"https://{domain}/fetch"
        redirect_url = f"https://{domain}/redirect"
        program = {"handle": handle, "policy": "Automated security testing is permitted.",
                   "research_eligible": True, "url": "https://program.example/policy"}
        raw_scopes = [
            {"id": "source", "attributes": {"asset_type": "DOMAIN",
             "asset_identifier": domain, "eligible_for_submission": True,
             "eligible_for_bounty": True, "instruction": "Automated security testing is permitted.", "max_severity": "high",
             "reference": "scope-source"}},
            {"id": "redirect", "attributes": {"asset_type": "DOMAIN",
             "asset_identifier": domain, "eligible_for_submission": True,
             "eligible_for_bounty": True, "instruction": "Automated security testing is permitted.", "max_severity": "high",
             "reference": "scope-redirect"}},
        ]
        discovered = {"observations": [{"url": f"https://{domain}/", "scope_reference": "scope-source",
            "surface_manifest": {"inventory_truncated": False, "pagination_complete": True,
                "cycle_complete": True, "endpoints": [{"url": f"http://{domain}/fetch?url=secret",
                    "declared_methods": ["GET"], "query_parameter_names": ["url"],
                    "class_hints": ["ssrf"]}]}}]}
        source_asset = ScopedAsset(domain, "DOMAIN", True, True, "", "high", "scope-source", handle)
        with patch("hunter350.autonomous_validation._current_assets", return_value=[source_asset]), \
             patch("hunter350.autonomous_validation._request", return_value={
                 "status": 200, "headers": {}, "body": "", "has_set_cookie": False,
             }), \
             patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                   side_effect=lambda *args, **kwargs: (lambda **inner: True)), \
             patch("hunter350.autonomous_validation.time.sleep"):
            live = run_autonomous_live_checks(program, discovered, max_checks=1, delay=0)
        self.assertGreater(live["checks_run"], 0)
        self.assertTrue(live["results"][0]["url"].startswith("https://"))
        adapter_target = live["results"][0]["url"]
        self.assertEqual(adapter_target, source_url)

        with tempfile.TemporaryDirectory() as directory:
            plan_path = Path(directory) / "ssrf-plan.json"
            plan = {"program_handle": handle, "scope_reference": "scope-source",
                "target_url": source_url + "?url={{callback_url}}",
                "callback_url_template": "https://callback.example.test/collect/{{token}}",
                "verifier_url_template": "https://callback.example.test/events/{{token}}",
                "researcher_owns_callback_endpoint": True,
                "redirector_url_template": redirect_url + "?to={{callback_url}}",
                "redirector_scope_reference": "scope-redirect"}
            plan_path.write_text(json.dumps(plan), encoding="utf-8")

            def controlled_get(url, *args, **kwargs):
                parsed = urlsplit(url)
                if "/events/" in parsed.path:
                    token = parsed.path.rsplit("/", 1)[-1]
                    return 200, json.dumps({"events": [{"token": token}]}).encode()
                return 202, b"accepted"

            state = Path(directory) / "research.json"
            evidence_root = Path(directory) / "evidence"
            ledger = Path(directory) / "evidence-provenance.jsonl"
            env = {"HUNTER350_RESEARCH_STATE": str(state),
                   "HUNTER350_EVIDENCE_ROOT": str(evidence_root),
                   "HUNTER350_EVIDENCE_PROVENANCE_PATH": str(ledger),
                   "HUNTER350_REQUEST_DELAY": "0.1"}
            with patch.dict(os.environ, env), \
                 patch("hunter350.ssrf_validation.fetch_program_details", return_value=program), \
                 patch("hunter350.ssrf_validation.fetch_structured_scopes", return_value=raw_scopes), \
                 patch("hunter350.ssrf_validation.ScopeAuthorizationGuard",
                       side_effect=lambda *args, **kwargs: (lambda **inner: True)), \
                 patch("hunter350.ssrf_validation._public_origin", return_value=("https", "callback.example.test", 443)), \
                 patch("hunter350.ssrf_validation._get", side_effect=controlled_get), \
                 patch("hunter350.ssrf_validation.time.sleep"):
                adapter_result = run_ssrf_plan(str(plan_path), return_evidence=True)

            self.assertEqual(adapter_result["proof_status"], "EVIDENCE_CAPTURED")
            chain_package = adapter_result["evidence_package"]
            self.assertEqual(chain_package["proof_adapter"], "owned_callback_ssrf_redirect_chain.v1")
            self.assertEqual(chain_package["class_proof"]["independent_token_matches"], 2)

            # Separately run the non-chain SSRF adapter to establish an
            # independent source component; both runs use researcher-owned
            # callback tokens and mocked controlled endpoints only.
            source_plan = dict(plan, redirector_url_template="")
            source_plan_path = Path(directory) / "source-plan.json"
            source_plan_path.write_text(json.dumps(source_plan), encoding="utf-8")
            with patch.dict(os.environ, env), \
                 patch("hunter350.ssrf_validation.fetch_program_details", return_value=program), \
                 patch("hunter350.ssrf_validation.fetch_structured_scopes", return_value=raw_scopes), \
                 patch("hunter350.ssrf_validation.ScopeAuthorizationGuard",
                       side_effect=lambda *args, **kwargs: (lambda **inner: True)), \
                 patch("hunter350.ssrf_validation._public_origin", return_value=("https", "callback.example.test", 443)), \
                 patch("hunter350.ssrf_validation._get", side_effect=controlled_get), \
                 patch("hunter350.ssrf_validation.time.sleep"):
                source_result = run_ssrf_plan(str(source_plan_path), return_evidence=True)
            from hunter350.validators import validate_evidence_package
            self.assertEqual(source_result["proof_status"], "EVIDENCE_CAPTURED",
                             validate_evidence_package(source_result["evidence_package"]))

            def result_row(result, scope_ref):
                package = result["evidence_package"]
                return {"url": package["target"], "target_url": package["target"],
                    "scope_reference": scope_ref, "proof_status": result["proof_status"],
                    "proof_adapter": package["proof_adapter"],
                    "proof_origin": package["proof_origin"], "evidence_package": package}

            source_row = result_row(source_result, "scope-source")
            chain_row = result_row(adapter_result, "scope-source")
            with patch.dict(os.environ, env), \
                 patch("hunter350.evidence_pipeline.fetch_program_details", return_value=program), \
                 patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=raw_scopes), \
                 patch("hunter350.evidence_pipeline.send_detailed_report", return_value={"state": "SENT"}):
                final_gate = process_live_evidence_results(
                    [source_row, chain_row], handle, program=program,
                )
            self.assertEqual(final_gate["validated"], 2)
            self.assertEqual(final_gate["external_submissions"], 0)
            self.assertEqual(final_gate["fixture_only_withheld"], 0)
            records = list(evidence_root.rglob("*.json"))
            self.assertEqual(len(records), 2)
            self.assertTrue(all(json.loads(path.read_text())["record_type"]
                                == "NORMALIZED_EVIDENCE_RECORD_NOT_RAW_CAPTURE" for path in records))
            provenance = verify_provenance(evidence_root, ledger)
            self.assertEqual(provenance["status"], "VERIFIED")
            reloaded_chain = next(json.loads(path.read_text()) for path in records
                                  if json.loads(path.read_text())["validator"] == "ssrf_open_redirect_chain")

            self.assertEqual(reloaded_chain["class_proof"]["independent_token_matches"], 2)
            plan_rows = [{"id": "e2e-chain", "program": handle, "components": [
                {"endpoint": source_url, "class": "ssrf", "scope_reference": "scope-source"},
                {"endpoint": redirect_url, "class": "open_redirect", "scope_reference": "scope-redirect"},
            ]}]
            reloaded_chain_row = {
                "url": reloaded_chain["target"],
                "target_url": reloaded_chain["target"],
                "scope_reference": reloaded_chain["scope_reference"],
                "proof_status": "EVIDENCE_CAPTURED",
                "proof_adapter": reloaded_chain["proof_adapter"],
                "proof_origin": reloaded_chain["proof_origin"],
                "evidence_package": {
                    "program": reloaded_chain["program"],
                    "target": reloaded_chain["target"],
                    "validator": reloaded_chain["validator"],
                    "proof_adapter": reloaded_chain["proof_adapter"],
                    "proof_origin": reloaded_chain["proof_origin"],
                    "scope_reference": reloaded_chain["scope_reference"],
                    "evidence": {"reproducible": reloaded_chain["chain_evidence"]["reproducible"]},
                    "chain_evidence": reloaded_chain["chain_evidence"],
                    "class_proof": reloaded_chain["class_proof"],
                },
            }
            edge_analysis = assess_chain_edges(
                program, plan_rows, [reloaded_chain_row], [source_row],
            )
            self.assertEqual(edge_analysis["status"], "CHAIN_EDGE_PROVEN", edge_analysis)
            self.assertEqual(len(edge_analysis["proven_edges"]), 1)
            self.assertEqual(reloaded_chain["proof_adapter"],
                             "owned_callback_ssrf_redirect_chain.v1")
            chain_record_path = next(path for path in records
                                     if json.loads(path.read_text())["validator"]
                                     == "ssrf_open_redirect_chain")
            chain_record_path.write_text(chain_record_path.read_text() + " ", encoding="utf-8")
            self.assertEqual(
                verify_provenance(evidence_root, ledger)["status"],
                "INTEGRITY_FAILURE",
            )


if __name__ == "__main__":
    unittest.main()
