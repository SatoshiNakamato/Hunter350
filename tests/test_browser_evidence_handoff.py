"""Browser XSS evidence provenance and evidence-gate handoff regressions."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from hunter350.autonomous import _browser_evidence_row
from hunter350.browser import _active_validation_authorization_evidence
from hunter350.evidence_pipeline import process_live_evidence_results
from hunter350.impact_gate import evaluate_finding
from hunter350.validators import validate_evidence_package


class BrowserEvidenceHandoffTests(unittest.TestCase):
    def test_permission_field_is_derived_from_fresh_authorization_result(self):
        class Guard:
            reason = "CURRENT_PROGRAM_POLICY_BLOCKED"

            def __init__(self, authorized):
                self.authorized = authorized
                self.calls = []

            def __call__(self, *, force=False):
                self.calls.append(force)
                return self.authorized

        allowed = Guard(True)
        denied = Guard(False)

        self.assertEqual(
            _active_validation_authorization_evidence(allowed),
            {"policy_allows_test": True, "authorization_reason": "AUTHORIZED"},
        )
        self.assertEqual(
            _active_validation_authorization_evidence(denied),
            {
                "policy_allows_test": False,
                "authorization_reason": "CURRENT_PROGRAM_POLICY_BLOCKED",
            },
        )
        self.assertEqual(allowed.calls, [True])
        self.assertEqual(denied.calls, [True])
        self.assertEqual(
            _active_validation_authorization_evidence(None),
            {
                "policy_allows_test": False,
                "authorization_reason": "ACTIVE_VALIDATION_AUTHORIZATION_NOT_ESTABLISHED",
            },
        )

    def test_browser_package_passes_impact_gate_and_adaptive_handoff_preserves_origin(self):
        package = {
            "title": "Reflected input executes a researcher-controlled DOM canary",
            "program": "sample-program",
            "target": "https://app.example/search",
            "scope_reference": "scope-a",
            "validator": "xss",
            "proof_adapter": "isolated_browser_dom_canary.v1",
            "proof_origin": "ISOLATED_BROWSER_CANARY",
            "evidence": {
                "scope_confirmed": True,
                "scope_authorization_mode": "BROWSER_AUTOMATION_AND_ACTIVE_VALIDATION",
                "policy_allows_test": True,
                "authorization_reason": "AUTHORIZED",
                "reproducible": True,
                "actual_security_failure": True,
                "demonstrated_impact": True,
                "researcher_controlled_data": True,
                "alternative_explanations_checked": True,
                "evidence_artifact": "Two independent DOM-only canaries executed.",
                "impact_statement": "Attacker-controlled markup executed in the page origin.",
                "reproduction_steps": ["Open the exact in-scope URL with a unique inert canary."],
            },
            "class_proof": {
                "browser_execution_verified": True,
                "browser_execution_in_isolated_context": True,
                "controlled_template_context_proof": True,
                "researcher_canary": True,
                "expected_origin_verified": True,
                "fixture_id": "hunter350-isolated-anonymous-browser",
                "execution_origin": "https://app.example",
                "unique_dom_canary_executed": True,
                "isolated_context": True,
                "cookies_or_storage_accessed": False,
            },
        }
        canary = {"proof_status": "EVIDENCE_CAPTURED", "evidence_package": package}
        row = _browser_evidence_row(package, canary)

        self.assertEqual(row["proof_origin"], "ISOLATED_BROWSER_CANARY")
        self.assertIs(row["evidence_package"], package)
        self.assertTrue(evaluate_finding(package["evidence"]).reportable)
        self.assertTrue(validate_evidence_package(package).reportable)

        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "browser-proof", "duplicate": False}

            def save(self):
                return None

        current_scope = {
            "id": "scope-a",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "app.example",
                "eligible_for_submission": True,
                "eligible_for_bounty": True,
                "instruction": "",
                "max_severity": "critical",
                "reference": "scope-a",
            },
        }
        with (
            patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()),
            patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                "handle": "sample-program",
                "policy": "Automated security testing is permitted.",
                "research_eligible": True,
            }),
            patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[current_scope]),
            patch("hunter350.evidence_pipeline.validate_evidence_package",
                  return_value=SimpleNamespace(reportable=True, status="REPORTABLE")),
            patch("hunter350.evidence_pipeline._record_validated_evidence", return_value={
                "relative_path": "sample-program/xss.json",
                "sha256": "a" * 64,
                "sequence": 1,
                "event_hash": "b" * 64,
            }),
            patch("hunter350.evidence_pipeline._provenance_delivery_check", return_value=(True, "VERIFIED")),
            patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC"),
            patch("hunter350.evidence_pipeline.send_detailed_report", return_value={"state": "SENT"}),
        ):
            result = process_live_evidence_results(
                [row], "sample-program",
                program={"handle": "sample-program", "policy": "Automated security testing is permitted."},
            )

            self.assertEqual(result["validated"], 1)
            self.assertEqual(result["pending"], 0)
            self.assertTrue(result["email_sent"])
            self.assertEqual(result["external_submissions"], 0)
