"""Regression tests for trusted, scope-bound live chain proof."""
import hashlib
import unittest

from hunter350.chain_edge_evidence import assess_chain_edges
from hunter350.live_proof_registry import (
    LIVE_PROOF_ADAPTERS,
    live_adapter_catalog,
    trusted_live_adapter,
)


class LiveProofRegistryTests(unittest.TestCase):
    def test_capability_audit_reports_real_wordlist_and_nuclei_state(self):
        from hunter350.capability_audit import build_capability_snapshot
        snapshot = build_capability_snapshot()
        self.assertGreater(snapshot["active_discovery"]["wordlist_entries"], 10000)
        self.assertEqual(snapshot["active_discovery"]["page_size"], 100)
        self.assertEqual(snapshot["active_discovery"]["surface_endpoint_page_size"], 250)
        self.assertEqual(snapshot["active_discovery"]["javascript_script_page_size"], 20)
        self.assertTrue(snapshot["active_discovery"]["persistent_resume"])
        self.assertTrue(snapshot["nuclei"]["dast_fuzzing_enabled"])
        self.assertTrue(snapshot["nuclei"]["query_parameter_fuzzing_templates_enabled"])
        self.assertTrue(snapshot["nuclei"]["payload_dictionary_templates_enabled"])
        self.assertTrue(snapshot["nuclei"]["read_only_graphql_post_enabled"])
        self.assertIn("fuzz", snapshot["nuclei"]["included_tags"])
        self.assertNotIn("unsafe", snapshot["nuclei"]["included_tags"])
        self.assertTrue(snapshot["nuclei"]["oast_uses_researcher_owned_server_only"])
        self.assertFalse(snapshot["nuclei"]["matches_are_report_proof"])

    def test_only_explicit_adapter_class_pairs_are_trusted(self):
        self.assertTrue(trusted_live_adapter("owned_callback_ssrf.v1", "ssrf"))
        self.assertTrue(trusted_live_adapter(
            "owned_callback_ssrf_redirect_chain.v1", "ssrf_open_redirect_chain",
        ))
        self.assertTrue(trusted_live_adapter("owned_synthetic_authorization.v1", "authorization"))
        self.assertTrue(trusted_live_adapter("owned_synthetic_authorization.v1", "idor"))
        self.assertTrue(trusted_live_adapter("owned_synthetic_authorization.v1", "api_exposure"))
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
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "target": "https://app.example.test/fetch", "vulnerability_class": "ssrf",
                "scope_reference": source_scope, "proof_adapter": source_adapter,
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            },
        }, {
            "proof_status": "EVIDENCE_CAPTURED", "proof_adapter": "isolated_browser_dom_canary.v1",
            "proof_origin": "ISOLATED_BROWSER_CANARY",
            "scope_reference": target_scope, "target_url": "https://app.example.test/redirect",
            "evidence_package": {
                "target": "https://app.example.test/redirect", "vulnerability_class": "xss",
                "scope_reference": target_scope, "proof_adapter": "isolated_browser_dom_canary.v1",
                "proof_origin": "ISOLATED_BROWSER_CANARY",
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
            "proof_adapter": "unregistered_edge_adapter.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
        }
        edge_rows = [{
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "chain_edge": edge,
            },
        }]
        return program, plans, edge_rows, observations

    def test_unregistered_edge_adapter_cannot_prove_chain_even_with_live_components(self):
        program, plans, edges, components = self._inputs()
        result = assess_chain_edges(program, plans, edges, components)
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")
        self.assertEqual(result["proven_edges"], [])
        self.assertTrue(result["rejected_edge_claims"])
        self.assertFalse(result["rejected_edge_claims"][0]["checks"]["registered_edge_adapter"])

    def test_registered_ssrf_redirect_chain_adapter_proves_redirector_hop_with_independent_source(self):
        program = {"handle": "sample-program"}
        fetch_url = "https://app.example.test/fetch"
        redirect_url = "https://app.example.test/redirect"
        artifact = "two unique researcher callback tokens matched exactly"
        package = {
            "program": "sample-program",
            "target": fetch_url,
            "validator": "ssrf_open_redirect_chain",
            "proof_adapter": "owned_callback_ssrf_redirect_chain.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "scope_reference": "scope-a",
            "evidence": {"reproducible": True},
            "class_proof": {"independent_token_matches": 2},
            "chain_evidence": {
                "dependency_proven": True,
                "combined_impact_reproduced": True,
                "dependency": "The server-side fetcher followed the in-scope redirector.",
                "combined_impact": "Two unique researcher callbacks were independently received.",
                "evidence_artifact": artifact,
                "evidence_sha256": hashlib.sha256(artifact.encode()).hexdigest(),
                "proof_adapter": "owned_callback_ssrf_redirect_chain.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "components": [
                    {"class": "server_side_request_forgery", "target": fetch_url,
                     "scope_reference": "scope-a"},
                    {"class": "open_redirect", "target": redirect_url,
                     "scope_reference": "scope-b"},
                ],
            },
        }
        row = {
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf_redirect_chain.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "scope_reference": "scope-a",
            "target_url": fetch_url,
            "evidence_package": package,
        }
        plans = [{
            "id": "ssrf-open-redirect",
            "program": "sample-program",
            "components": [
                {"endpoint": fetch_url, "class": "ssrf", "scope_reference": "scope-a"},
                {"endpoint": redirect_url, "class": "open_redirect", "scope_reference": "scope-b"},
            ],
        }]
        # The chain adapter establishes the redirector hop only through its
        # registered, repeatable two-token contract. The source SSRF remains an
        # independently trusted component proof; no unrelated class is inferred.
        source_component = {
            "url": fetch_url, "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "target": fetch_url, "validator": "ssrf",
                "vulnerability_class": "ssrf", "scope_reference": "scope-a",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            },
        }
        result = assess_chain_edges(program, plans, [row], [source_component])
        self.assertEqual(result["status"], "CHAIN_EDGE_PROVEN")
        self.assertEqual(len(result["proven_edges"]), 1)
        checks = result["proven_edges"][0]["checks"]
        self.assertTrue(checks["registered_edge_adapter"])
        self.assertTrue(checks["source_component_independently_proven"])
        self.assertTrue(checks["registered_adapter_proves_target_hop"])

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

    def test_malformed_endpoint_port_fails_closed_without_raising(self):
        # urlsplit/port parsing raises on out-of-range ports; at this
        # boundary that must read as "not a valid HTTPS endpoint", never an
        # exception escaping the (unwrapped) autonomous caller.
        program, plans, edges, components = self._inputs()
        bad = "https://app.example.test:99999/fetch"
        plans[0]["components"][0]["endpoint"] = bad
        edges[0]["evidence_package"]["chain_edge"]["from_endpoint"] = bad
        result = assess_chain_edges(program, plans, edges, components)
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")
        self.assertEqual(result["proven_edges"], [])

    def test_malformed_reproduction_count_fails_closed_without_raising(self):
        obs = [{
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program", "validator": "ssrf_open_redirect_chain",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "evidence": {"reproducible": True},
                "class_proof": {"independent_token_matches": [2]},
                "chain_evidence": {
                    "components": [
                        {"target": "https://app.example.test/fetch", "class": "ssrf",
                         "scope_reference": "scope-a"},
                        {"target": "https://app.example.test/redirect", "class": "open_redirect",
                         "scope_reference": "scope-b"},
                    ],
                    "dependency_proven": True, "combined_impact_reproduced": True,
                    "evidence_artifact": "art", "evidence_sha256": "0" * 64,
                },
            },
        }]
        result = assess_chain_edges({"handle": "sample-program"}, [], obs, [])
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")
        self.assertEqual(result["proven_edges"], [])

    def test_non_dict_component_fails_closed_without_raising(self):
        obs = [{
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program", "validator": "ssrf_open_redirect_chain",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "evidence": {"reproducible": True},
                "class_proof": {"independent_token_matches": 2},
                "chain_evidence": {
                    "components": [
                        "not-a-dict",
                        {"target": "https://app.example.test/redirect", "class": "open_redirect"},
                    ],
                    "dependency_proven": True, "combined_impact_reproduced": True,
                    "evidence_artifact": "art", "evidence_sha256": "0" * 64,
                },
            },
        }]
        result = assess_chain_edges({"handle": "sample-program"}, [], obs, [])
        self.assertEqual(result["status"], "CHAIN_EDGE_NOT_PROVEN")
        self.assertEqual(result["proven_edges"], [])


if __name__ == "__main__":
    unittest.main()
