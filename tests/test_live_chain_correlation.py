"""Cross-cycle attack-chain correlation in the live evidence pipeline.

Validated live findings and assessor-proven dependency edges must persist
across cycles so a finding validated in one cycle can chain with a finding
validated in a later cycle. Chains are formed only from findings that
passed the full evidence gate and edges that passed assess_chain_edges;
co-occurrence alone never creates an edge or a chain claim.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from hunter350.evidence_pipeline import (
    _resolve_chain_edges,
    process_live_evidence_results,
)
from hunter350.research_memory import ResearchMemory
from hunter350.ssrf_validation import run_ssrf_plan


def _validated_shape(**overrides):
    row = {
        "id": "ssrf-111111111111",
        "program": "pipeline-demo",
        "target": "https://app.example.test/fetch",
        "root_cause": "ssrf",
        "impact_type": "ssrf",
        "severity": "low",
        "scope_confirmed": True,
        "policy_allows_test": True,
        "reproducible": True,
        "actual_security_failure": True,
        "demonstrated_impact": True,
        "researcher_controlled_data": True,
        "evidence_artifact": "controlled callback tokens matched twice",
        "impact_statement": "Server fetched a researcher-controlled URL.",
        "reproduction_steps": "1. Request the fetch endpoint with the callback URL.",
    }
    row.update(overrides)
    return row


class ChainPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state_path = str(Path(self.temp.name) / "research.json")
        patcher = patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": self.state_path})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.temp.cleanup)

    def test_validated_findings_round_trip_with_severity_preserved(self):
        memory = ResearchMemory(self.state_path)
        recorded = memory.record_validated_chain_findings(
            "pipeline-demo", [_validated_shape()],
        )
        self.assertEqual(recorded, 1)
        # A later worker cycle (fresh instance) must see the finding,
        # including its low severity -- low findings are chain components,
        # not discardable noise.
        reloaded = ResearchMemory(self.state_path)
        findings = reloaded.validated_chain_findings("pipeline-demo")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "low")
        self.assertEqual(findings[0]["target"], "https://app.example.test/fetch")
        self.assertIs(findings[0]["demonstrated_impact"], True)

    def test_unvalidated_or_malformed_findings_are_not_persisted(self):
        memory = ResearchMemory(self.state_path)
        recorded = memory.record_validated_chain_findings("pipeline-demo", [
            _validated_shape(id="bad-1", demonstrated_impact=False),
            _validated_shape(id="", target="https://app.example.test/fetch"),
            _validated_shape(id="bad-2", evidence_artifact=""),
            "not-a-dict",
        ])
        self.assertEqual(recorded, 0)
        self.assertEqual(memory.validated_chain_findings("pipeline-demo"), [])

    def test_only_proven_edges_are_persisted(self):
        memory = ResearchMemory(self.state_path)
        proven = {
            "proof_status": "EVIDENCE_CAPTURED",
            "from_endpoint": "https://app.example.test/fetch",
            "from_class": "ssrf",
            "to_endpoint": "https://app.example.test/redirect",
            "to_class": "open_redirect",
            "dependency": "SSRF callback is redirected by the open redirector.",
            "combined_impact": "Attacker-controlled fetch reaches internal redirector.",
            "evidence_sha256": "a" * 64,
            "proof_origin": "LIVE_VALIDATOR",
        }
        unproven = {**proven, "proof_status": "NOT_PROVEN",
                    "to_endpoint": "https://app.example.test/other"}
        recorded = memory.record_chain_edges("pipeline-demo", [proven, unproven])
        self.assertEqual(recorded, 1)
        edges = ResearchMemory(self.state_path).chain_edges_for("pipeline-demo")
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]["to_class"], "open_redirect")

    def test_ambiguous_edge_resolution_is_skipped(self):
        # Two distinct findings share the same target+class (different
        # impact types): resolving an edge to either would be a guess, so
        # the edge must be dropped, never attached arbitrarily.
        findings = [
            _validated_shape(id="ssrf-aaaaaaaaaaaa", impact_type="ssrf"),
            _validated_shape(id="ssrf-bbbbbbbbbbbb", impact_type="information_disclosure"),
            _validated_shape(
                id="open_redirect-cccccccccccc",
                target="https://app.example.test/redirect",
                root_cause="open_redirect",
                impact_type="information_disclosure",
            ),
        ]
        edges = [{
            "from_endpoint": "https://app.example.test/fetch",
            "from_class": "ssrf",
            "to_endpoint": "https://app.example.test/redirect",
            "to_class": "open_redirect",
            "dependency": "dep", "combined_impact": "impact",
            "evidence_sha256": "a" * 64,
        }]
        self.assertEqual(_resolve_chain_edges(edges, findings), [])

    def test_chain_package_finding_is_not_a_component_candidate(self):
        # The ssrf_open_redirect_chain package shares the source SSRF
        # finding's target/class. It is edge evidence, not a second
        # component, so it must not make resolution ambiguous.
        findings = [
            _validated_shape(id="ssrf-aaaaaaaaaaaa"),
            _validated_shape(id="ssrf_open_redirect_chain-aaaaaaaaaaaa"),
            _validated_shape(
                id="open_redirect-bbbbbbbbbbbb",
                target="https://app.example.test/redirect",
                root_cause="open_redirect",
                impact_type="information_disclosure",
            ),
        ]
        edges = [{
            "from_endpoint": "https://app.example.test/fetch",
            "from_class": "ssrf",
            "to_endpoint": "https://app.example.test/redirect",
            "to_class": "open_redirect",
            "dependency": "dep", "combined_impact": "impact",
            "evidence_sha256": "a" * 64,
        }]
        resolved = _resolve_chain_edges(edges, findings)
        self.assertEqual(len(resolved), 1)
        self.assertEqual(resolved[0]["source"], "ssrf-aaaaaaaaaaaa")

    def test_unambiguous_edge_resolution_maps_to_finding_ids(self):
        findings = [
            _validated_shape(id="ssrf-aaaaaaaaaaaa"),
            _validated_shape(
                id="open_redirect-bbbbbbbbbbbb",
                target="https://app.example.test/redirect",
                root_cause="open_redirect",
                impact_type="information_disclosure",
            ),
        ]
        edges = [{
            "from_endpoint": "https://app.example.test/fetch",
            "from_class": "ssrf",
            "to_endpoint": "https://app.example.test/redirect",
            "to_class": "open_redirect",
            "dependency": "dep", "combined_impact": "impact",
            "evidence_sha256": "a" * 64,
        }]
        resolved = _resolve_chain_edges(edges, findings)
        self.assertEqual(len(resolved), 1)
        self.assertEqual(resolved[0]["source"], "ssrf-aaaaaaaaaaaa")
        self.assertEqual(resolved[0]["target"], "open_redirect-bbbbbbbbbbbb")
        self.assertIs(resolved[0]["dependency_proven"], True)


class LiveChainCorrelationTests(unittest.TestCase):
    """Real SSRF adapters -> live gate -> persisted findings/edges -> chain."""

    def _adapter_rows(self, directory, program, raw_scopes, env):
        handle = program["handle"]
        domain = "app.example.test"
        source_url = f"https://{domain}/fetch"
        plan = {"program_handle": handle, "scope_reference": "scope-source",
                "target_url": source_url + "?url={{callback_url}}",
                "callback_url_template": "https://callback.example.test/collect/{{token}}",
                "verifier_url_template": "https://callback.example.test/events/{{token}}",
                "researcher_owns_callback_endpoint": True,
                "redirector_url_template": f"https://{domain}/redirect?to=" + "{{callback_url}}",
                "redirector_scope_reference": "scope-redirect"}
        plan_path = Path(directory) / "ssrf-plan.json"
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        source_plan = dict(plan, redirector_url_template="")
        source_plan_path = Path(directory) / "source-plan.json"
        source_plan_path.write_text(json.dumps(source_plan), encoding="utf-8")

        def controlled_get(url, *args, **kwargs):
            parsed = urlsplit(url)
            if "/events/" in parsed.path:
                token = parsed.path.rsplit("/", 1)[-1]
                return 200, json.dumps({"events": [{"token": token}]}).encode()
            return 202, b"accepted"

        def run(plan_file):
            with patch.dict(os.environ, env), \
                 patch("hunter350.ssrf_validation.fetch_program_details", return_value=program), \
                 patch("hunter350.ssrf_validation.fetch_structured_scopes", return_value=raw_scopes), \
                 patch("hunter350.ssrf_validation.ScopeAuthorizationGuard",
                       side_effect=lambda *a, **k: (lambda **inner: True)), \
                 patch("hunter350.ssrf_validation._public_origin",
                       return_value=("https", "callback.example.test", 443)), \
                 patch("hunter350.ssrf_validation._get", side_effect=controlled_get), \
                 patch("hunter350.ssrf_validation.time.sleep"):
                return run_ssrf_plan(str(plan_file), return_evidence=True)

        def result_row(result, scope_ref):
            package = result["evidence_package"]
            return {"url": package["target"], "target_url": package["target"],
                    "scope_reference": scope_ref,
                    "proof_status": result["proof_status"],
                    "proof_adapter": package["proof_adapter"],
                    "proof_origin": package["proof_origin"],
                    "evidence_package": package}

        return result_row(run(source_plan_path), "scope-source"), \
            result_row(run(plan_path), "scope-source")

    def test_findings_and_edges_from_earlier_cycles_form_a_delivered_chain(self):
        handle = "pipeline-demo"
        domain = "app.example.test"
        program = {"handle": handle, "policy": "Automated security testing is permitted.",
                   "research_eligible": True, "url": "https://program.example/policy"}
        raw_scopes = [
            {"id": "source", "attributes": {"asset_type": "DOMAIN",
             "asset_identifier": domain, "eligible_for_submission": True,
             "eligible_for_bounty": True,
             "instruction": "Automated security testing is permitted.",
             "max_severity": "high", "reference": "scope-source"}},
            {"id": "redirect", "attributes": {"asset_type": "DOMAIN",
             "asset_identifier": domain, "eligible_for_submission": True,
             "eligible_for_bounty": True,
             "instruction": "Automated security testing is permitted.",
             "max_severity": "high", "reference": "scope-redirect"}},
        ]
        sent_bodies = []

        def fake_send(body, subject="", idempotency_key="", finding_keys=None):
            sent_bodies.append(body)
            return {"state": "SENT"}

        with tempfile.TemporaryDirectory() as directory:
            env = {"HUNTER350_RESEARCH_STATE": str(Path(directory) / "research.json"),
                   "HUNTER350_EVIDENCE_ROOT": str(Path(directory) / "evidence"),
                   "HUNTER350_EVIDENCE_PROVENANCE_PATH": str(Path(directory) / "ledger.jsonl"),
                   "HUNTER350_REQUEST_DELAY": "0.1"}
            source_row, chain_row = self._adapter_rows(directory, program, raw_scopes, env)

            def process(rows):
                with patch.dict(os.environ, env), \
                     patch("hunter350.evidence_pipeline.fetch_program_details", return_value=program), \
                     patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=raw_scopes), \
                     patch("hunter350.evidence_pipeline.send_detailed_report", side_effect=fake_send):
                    return process_live_evidence_results(rows, handle, program=program)

            # Cycle 1: both adapter findings validate and are persisted as
            # cross-cycle chain components; no chain is fabricated yet
            # because no assessed edge or independent redirect finding
            # exists in persisted state.
            first = process([source_row, chain_row])
            self.assertEqual(first["validated"], 2, first)
            self.assertEqual(first["chain_findings_persisted"], 2)
            self.assertEqual(first["chains_delivered"], 0)
            self.assertNotIn("Demonstrated vulnerability chains", sent_bodies[-1])

            # The assessor proves the SSRF -> open-redirect edge from the
            # chain adapter observation + independent source proof. The
            # redirect component is persisted exactly as the gate would
            # persist it had it validated in an earlier cycle.
            from hunter350.chain_edge_evidence import assess_chain_edges
            plan_rows = [{"id": "e2e-chain", "program": handle, "components": [
                {"endpoint": f"https://{domain}/fetch", "class": "ssrf",
                 "scope_reference": "scope-source"},
                {"endpoint": f"https://{domain}/redirect", "class": "open_redirect",
                 "scope_reference": "scope-redirect"},
            ]}]
            assessment = assess_chain_edges(program, plan_rows, [chain_row], [source_row])
            self.assertEqual(assessment["status"], "CHAIN_EDGE_PROVEN", assessment)
            with patch.dict(os.environ, env):
                memory = ResearchMemory()
                self.assertEqual(
                    memory.record_chain_edges(handle, assessment["proven_edges"]), 1,
                )
                self.assertEqual(memory.record_validated_chain_findings(handle, [
                    _validated_shape(
                        id="open_redirect-dddddddddddd",
                        target=f"https://{domain}/redirect",
                        root_cause="open_redirect",
                        impact_type="information_disclosure",
                        severity="low",
                    ),
                ]), 1)

            # Cycle 2: the SSRF component revalidates. The delivered email
            # must now contain the cross-cycle chain (earlier-cycle SSRF +
            # redirect findings joined by the persisted proven edge).
            second = process([source_row])
            self.assertEqual(second["validated"], 1, second)
            self.assertEqual(second["chains_delivered"], 1)
            self.assertIn("Demonstrated vulnerability chains", sent_bodies[-1])
            self.assertIn("ssrf-", sent_bodies[-1])
            self.assertIn("open_redirect-dddddddddddd", sent_bodies[-1])


if __name__ == "__main__":
    unittest.main()
