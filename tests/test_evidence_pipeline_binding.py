"""Evidence hand-off binding regressions."""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hunter350.evidence_pipeline import (
    _endpoint_identity,
    _record_validated_evidence,
    process_evidence_package,
    process_live_evidence_results,
)
from hunter350.evidence_provenance import verify_provenance


class EvidencePipelineBindingTests(unittest.TestCase):
    def test_imported_evidence_package_cannot_email_out_of_scope_target(self):
        class Memory:
            def record_finding(self, _finding):
                self.fail("out-of-scope package must not enter finding memory")
            def record_run(self, _event, _details):
                return None
        package = {
            "program": "sample-program", "target": "https://evil.example/api/item",
            "scope_reference": "scope-a", "validator": "ssrf",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence": {"scope_confirmed": True, "policy_allows_test": True},
        }
        scope = {"id": "scope-a", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "app.example",
            "eligible_for_submission": True, "eligible_for_bounty": False,
            "instruction": "", "max_severity": "critical", "reference": "scope-a",
        }}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.json"
            path.write_text(json.dumps({"packages": [package]}), encoding="utf-8")
            with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
                 patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                     "handle": "sample-program", "policy": "Automated security testing is permitted.",
                     "research_eligible": True, "url": "https://example.test/program",
                 }), \
                 patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[scope]), \
                 patch("hunter350.evidence_pipeline.validate_evidence_package",
                       return_value=SimpleNamespace(reportable=True, status="REPORTABLE")), \
                 patch("hunter350.evidence_pipeline.send_detailed_report") as send:
                self.assertEqual(process_evidence_package(str(path)), 0)
        send.assert_not_called()

    def test_imported_evidence_package_requires_registered_proof_origin(self):
        package = {
            "program": "sample-program", "target": "https://app.example/api/item",
            "scope_reference": "scope-a", "validator": "ssrf",
            "proof_adapter": "unregistered.v1", "proof_origin": "RESEARCHER_OWNED_CALLBACK",
        }
        from hunter350.evidence_pipeline import _manual_package_authorization
        self.assertEqual(_manual_package_authorization(package), (False, "UNTRUSTED_PROOF_ADAPTER_ORIGIN"))
    def test_endpoint_identity_ignores_query_but_binds_http_scheme_origin_port_and_path(self):
        self.assertEqual(
            _endpoint_identity("https://app.example/api/item?id=one"),
            _endpoint_identity("https://APP.example/api/item?id=two"),
        )
        self.assertIsNotNone(_endpoint_identity("http://app.example/api/item"))
        self.assertNotEqual(
            _endpoint_identity("http://app.example/api/item"),
            _endpoint_identity("https://app.example/api/item"),
        )
        self.assertIsNone(_endpoint_identity("https://app.example:8443/api/item"))
        self.assertNotEqual(
            _endpoint_identity("https://app.example/api/item"),
            _endpoint_identity("https://app.example/api/other"),
        )
        self.assertNotEqual(
            _endpoint_identity("https://app.example/api/item"),
            _endpoint_identity("https://other.example/api/item"),
        )

    def test_registered_adapter_requires_matching_proof_origin_and_captured_status(self):
        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "UNTRUSTED_ORIGIN",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "scope_reference": "scope-a",
            },
        }
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": os.path.join(directory, "research.json")}), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate:
            result = process_live_evidence_results([row], "sample-program")
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 1)
        self.assertFalse(result["email_sent"])
        validate.assert_not_called()

    def test_registered_adapter_with_matching_origin_can_reach_full_validator(self):
        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "test-fingerprint", "duplicate": False}
            def save(self):
                return None

        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "scope_reference": "scope-a",
                "title": "Validated SSRF proof",
            },
        }
        current_scope = {
            "id": "scope-a",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "app.example",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "",
                "max_severity": "critical",
                "reference": "scope-a",
            },
        }
        with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
             patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                 "handle": "sample-program", "policy": "automated testing allowed",
                 "research_eligible": True,
             }), \
             patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[current_scope]), \
             patch("hunter350.evidence_pipeline.validate_evidence_package",
                   return_value=SimpleNamespace(reportable=True, status="REPORTABLE")), \
             patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC"), \
             patch("hunter350.evidence_pipeline._record_validated_evidence", return_value={
                 "relative_path": "sample-program/record.json", "sha256": "a" * 64,
                 "sequence": 1, "event_hash": "b" * 64,
             }), \
             patch("hunter350.evidence_pipeline._provenance_delivery_check", return_value=(True, "VERIFIED")), \
             patch("hunter350.evidence_pipeline.send_detailed_report", return_value={"state": "SENT"}) as send:
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 1)
        self.assertEqual(result["pending"], 0)
        self.assertTrue(result["email_sent"])
        self.assertEqual(result["external_submissions"], 0)
        send.assert_called_once()

    def test_email_delivery_failure_is_not_reported_as_sent(self):

        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "test-fingerprint", "duplicate": False}
            def save(self):
                return None

        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "scope_reference": "scope-a",
                "title": "Validated SSRF proof",
            },
        }
        current_scope = {
            "id": "scope-a",
            "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "app.example",
                "eligible_for_submission": True, "eligible_for_bounty": False,
                "instruction": "", "max_severity": "critical", "reference": "scope-a",
            },
        }
        with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
             patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                 "handle": "sample-program", "policy": "automated testing allowed",
                 "research_eligible": True,
             }), \
             patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[current_scope]), \
             patch("hunter350.evidence_pipeline.validate_evidence_package",
                   return_value=SimpleNamespace(reportable=True, status="REPORTABLE")), \
             patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC"), \
             patch("hunter350.evidence_pipeline._record_validated_evidence", return_value={
                 "relative_path": "sample-program/record.json", "sha256": "a" * 64,
                 "sequence": 1, "event_hash": "b" * 64,
             }), \
             patch("hunter350.evidence_pipeline._provenance_delivery_check", return_value=(True, "VERIFIED")), \
             patch("hunter350.evidence_pipeline.send_detailed_report", side_effect=RuntimeError("smtp unavailable")):
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 1)
        self.assertFalse(result["email_sent"])
        self.assertEqual(result["error_type"], "RuntimeError")
        self.assertEqual(result["external_submissions"], 0)

    def test_normalized_evidence_record_is_hashed_and_ledgered(self):

        with tempfile.TemporaryDirectory() as directory:
            root = os.path.join(directory, "evidence")
            manifest = os.path.join(directory, "provenance.jsonl")
            package = {
                "program": "sample-program",
                "target": "https://app.example/api/item?token=must-not-be-stored",
                "scope_reference": "scope-a",
                "title": "Validated SSRF proof",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "evidence": {
                    "scope_confirmed": True,
                    "policy_allows_test": True,
                    "reproducible": True,
                    "actual_security_failure": True,
                    "demonstrated_impact": True,
                    "researcher_controlled_data": True,
                    "evidence_artifact": "two requests; token=redacted",
                    "impact_statement": "Controlled callback observed",
                    "reproduction_steps": ["Use researcher-owned callback"],
                },
            }
            with patch("hunter350.evidence_pipeline._evidence_storage_paths",
                       return_value=(Path(root), Path(manifest))):
                provenance = _record_validated_evidence(
                    package,
                    SimpleNamespace(status="REPORTABLE", impact_type="SSRF"),
                    {"fingerprint": "b" * 64},
                )
            artifact = Path(provenance["artifact_path"])
            stored = json.loads(artifact.read_text(encoding="utf-8"))
            self.assertEqual(stored["record_type"], "NORMALIZED_EVIDENCE_RECORD_NOT_RAW_CAPTURE")
            self.assertNotIn("must-not-be-stored", stored["target"])
            self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)
            verified = verify_provenance(root, manifest)
            self.assertEqual(verified["status"], "VERIFIED")
            self.assertEqual(verified["artifacts_verified"], 1)

    def test_policy_narrowed_to_scanner_only_withholds_report_email(self):
        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "scope_reference": "scope-a",
            },
        }
        with patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                 "handle": "sample-program", "policy": "automated scanning only",
                 "research_eligible": True,
             }), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate, \
             patch("hunter350.evidence_pipeline.send_detailed_report") as send:
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 1)
        self.assertFalse(result["email_sent"])
        validate.assert_not_called()
        send.assert_not_called()

    def test_unknown_email_delivery_response_is_never_reported_as_sent(self):
        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "test-fingerprint", "duplicate": False}
            def save(self):
                return None

        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program", "target": "https://app.example/api/item",
                "validator": "ssrf", "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK", "scope_reference": "scope-a",
                "title": "Validated SSRF proof",
            },
        }
        current_scope = {
            "id": "scope-a",
            "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "app.example",
                "eligible_for_submission": True, "eligible_for_bounty": False,
                "instruction": "", "max_severity": "critical", "reference": "scope-a",
            },
        }
        with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
             patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                 "handle": "sample-program", "policy": "automated testing allowed",
                 "research_eligible": True,
             }), \
             patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[current_scope]), \
             patch("hunter350.evidence_pipeline.validate_evidence_package",
                   return_value=SimpleNamespace(reportable=True, status="REPORTABLE")), \
             patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC"), \
             patch("hunter350.evidence_pipeline._record_validated_evidence", return_value={
                 "relative_path": "sample-program/record.json", "sha256": "a" * 64,
                 "sequence": 1, "event_hash": "b" * 64,
             }), \
             patch("hunter350.evidence_pipeline._provenance_delivery_check", return_value=(True, "VERIFIED")), \
             patch("hunter350.evidence_pipeline.send_detailed_report", return_value=None):
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 1)
        self.assertFalse(result["email_sent"])
        self.assertEqual(result["email_status"], "UNKNOWN")

    def test_failed_email_delivery_response_is_not_reported_as_sent(self):
        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "test-fingerprint", "duplicate": False}
            def save(self):
                return None

        row = {
            "url": "https://app.example/api/item", "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED", "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program", "target": "https://app.example/api/item",
                "validator": "ssrf", "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK", "scope_reference": "scope-a",
                "title": "Validated SSRF proof",
            },
        }
        current_scope = {
            "id": "scope-a",
            "attributes": {
                "asset_type": "DOMAIN", "asset_identifier": "app.example",
                "eligible_for_submission": True, "eligible_for_bounty": False,
                "instruction": "", "max_severity": "critical", "reference": "scope-a",
            },
        }
        with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
             patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                 "handle": "sample-program", "policy": "automated testing allowed",
                 "research_eligible": True,
             }), \
             patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[current_scope]), \
             patch("hunter350.evidence_pipeline.validate_evidence_package",
                   return_value=SimpleNamespace(reportable=True, status="REPORTABLE")), \
             patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC"), \
             patch("hunter350.evidence_pipeline._record_validated_evidence", return_value={
                 "relative_path": "sample-program/record.json", "sha256": "a" * 64,
                 "sequence": 1, "event_hash": "b" * 64,
             }), \
             patch("hunter350.evidence_pipeline._provenance_delivery_check", return_value=(True, "VERIFIED")), \
             patch("hunter350.evidence_pipeline.send_detailed_report",
                   return_value={"state": "FAILED", "last_error_type": "SMTPError"}):
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 1)
        self.assertFalse(result["email_sent"])
        self.assertEqual(result["email_status"], "FAILED")

    def test_unclear_current_policy_withholds_live_evidence_before_validation(self):
        row = {
            "url": "https://app.example/api/item", "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED", "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program", "target": "https://app.example/api/item",
                "validator": "ssrf", "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK", "scope_reference": "scope-a",
            },
        }
        with patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                 "handle": "sample-program",
                 "policy": "Welcome to our bug bounty program. Please act responsibly.",
                 "research_eligible": True,
             }), \
             patch("hunter350.evidence_pipeline.fetch_structured_scopes") as scopes, \
             patch("hunter350.registration.operator_authorization", return_value=None), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate, \
             patch("hunter350.evidence_pipeline.send_detailed_report") as send:
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 1)
        self.assertFalse(result["email_sent"])
        scopes.assert_not_called()
        validate.assert_not_called()
        send.assert_not_called()

    def test_removed_scope_reference_prevents_email_even_with_valid_adapter_evidence(self):
        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "scope_reference": "scope-a",
            },
        }
        with patch("hunter350.evidence_pipeline.fetch_program_details", return_value={
                 "handle": "sample-program", "policy": "automated testing allowed",
                 "research_eligible": True,
             }), \
             patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[]), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate, \
             patch("hunter350.evidence_pipeline.send_detailed_report") as send:
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 1)
        self.assertFalse(result["email_sent"])
        validate.assert_not_called()
        send.assert_not_called()

    def test_missing_source_scope_reference_withholds_report_package(self):
        row = {
            "url": "https://app.example/api/item?id=one",
            "proof_adapter": "isolated_browser_dom_canary.v1",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item?id=two",
                "proof_adapter": "isolated_browser_dom_canary.v1",
                "scope_reference": "scope-a",
            },
        }
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": os.path.join(directory, "research.json")}), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate:
            result = process_live_evidence_results([row], "sample-program")
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 1)
        self.assertFalse(result["email_sent"])
        validate.assert_not_called()

    def test_explicit_fixture_proofs_do_not_block_live_evidence_gate(self):
        rows = [
            {
                "url": f"https://fixture.example/api/test-{index}",
                "scope_reference": "scope-a",
                "proof_status": "FIXTURE_EVIDENCE_CAPTURED",
                "proof_adapter": "approved_class_fixture.v1",
                "proof_origin": "APPROVED_FIXTURE_ONLY",
                "fixture_only": True,
                "evidence_package": {
                    "program": "sample-program",
                    "target": f"https://fixture.example/api/test-{index}",
                    "proof_adapter": "approved_class_fixture.v1",
                    "proof_origin": "APPROVED_FIXTURE_ONLY",
                    "scope_reference": "scope-a",
                },
            }
            for index in range(2)
        ]
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": os.path.join(directory, "research.json")}), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate:
            result = process_live_evidence_results(rows, "sample-program")
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 0)
        self.assertEqual(result["fixture_only_withheld"], 2)
        self.assertFalse(result["email_sent"])
        validate.assert_not_called()

    def test_approved_fixture_adapter_can_never_be_a_live_report_source(self):
        row = {
            "url": "https://fixture.example/api/test",
            "scope_reference": "scope-a",
            "proof_adapter": "approved_class_fixture.v1",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://fixture.example/api/test",
                "proof_adapter": "approved_class_fixture.v1",
                "scope_reference": "scope-a",
            },
        }
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": os.path.join(directory, "research.json")}), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate:
            result = process_live_evidence_results([row], "sample-program")
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 1)
        self.assertFalse(result["email_sent"])
        validate.assert_not_called()

    def test_mismatched_scope_reference_withholds_report_package(self):
        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_adapter": "owned_callback_ssrf.v1",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "proof_adapter": "owned_callback_ssrf.v1",
                "scope_reference": "scope-b",
            },
        }
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {"HUNTER350_RESEARCH_STATE": os.path.join(directory, "research.json")}), \
             patch("hunter350.evidence_pipeline.validate_evidence_package") as validate:
            result = process_live_evidence_results([row], "sample-program")
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["pending"], 1)
        self.assertFalse(result["email_sent"])
        validate.assert_not_called()

    def test_live_email_survives_program_file_edited_mid_run(self):
        # fetch_program_details re-reads the local policy file on every call;
        # an operator edit between the authorization fetch and the email-loop
        # fetch must not abort delivery of already-persisted validated
        # evidence (the program URL in the report is decorative).
        from hunter350.program_library import ProgramLibraryError

        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "test-fingerprint", "duplicate": False}
            def save(self):
                return None

        row = {
            "url": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "proof_status": "EVIDENCE_CAPTURED",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence_package": {
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "scope_reference": "scope-a",
                "title": "Validated SSRF proof",
            },
        }
        current_scope = {
            "id": "scope-a",
            "attributes": {
                "asset_type": "DOMAIN",
                "asset_identifier": "app.example",
                "eligible_for_submission": True,
                "eligible_for_bounty": False,
                "instruction": "",
                "max_severity": "critical",
                "reference": "scope-a",
            },
        }
        good = {
            "handle": "sample-program", "policy": "automated testing allowed",
            "research_eligible": True,
        }
        with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
             patch("hunter350.evidence_pipeline.fetch_program_details",
                   side_effect=[good, ProgramLibraryError("edited mid-run")]), \
             patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[current_scope]), \
             patch("hunter350.evidence_pipeline.validate_evidence_package",
                   return_value=SimpleNamespace(reportable=True, status="REPORTABLE")), \
             patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC") as render, \
             patch("hunter350.evidence_pipeline._record_validated_evidence", return_value={
                 "relative_path": "sample-program/record.json", "sha256": "a" * 64,
                 "sequence": 1, "event_hash": "b" * 64,
             }), \
             patch("hunter350.evidence_pipeline._provenance_delivery_check", return_value=(True, "VERIFIED")), \
             patch("hunter350.evidence_pipeline.send_detailed_report", return_value={"state": "SENT"}) as send:
            result = process_live_evidence_results([row], "sample-program", program={
                "handle": "sample-program", "policy": "automated testing allowed"
            })
        self.assertEqual(result["validated"], 1)
        self.assertTrue(result["email_sent"])
        self.assertEqual(render.call_args.kwargs.get("program_url"), "")
        send.assert_called_once()

    def test_imported_package_email_survives_program_file_edited_mid_run(self):
        from hunter350.program_library import ProgramLibraryError

        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "test-fingerprint", "disposition": "NEW"}
            def record_run(self, _event, _details):
                return None

        package = {
            "program": "sample-program",
            "target": "https://app.example/api/item",
            "scope_reference": "scope-a",
            "validator": "ssrf",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence": {"scope_confirmed": True, "policy_allows_test": True},
        }
        scope = {"id": "scope-a", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "app.example",
            "eligible_for_submission": True, "eligible_for_bounty": False,
            "instruction": "", "max_severity": "critical", "reference": "scope-a",
        }}
        good = {
            "handle": "sample-program", "policy": "Automated security testing is permitted.",
            "research_eligible": True, "url": "https://example.test/program",
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "package.json"
            path.write_text(json.dumps({"packages": [package]}), encoding="utf-8")
            with patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
                 patch("hunter350.evidence_pipeline.fetch_program_details",
                       side_effect=[good, ProgramLibraryError("edited mid-run")]), \
                 patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[scope]), \
                 patch("hunter350.evidence_pipeline.validate_evidence_package",
                       return_value=SimpleNamespace(
                           reportable=True, status="REPORTABLE", validator="ssrf",
                           impact_type="ssrf")), \
                 patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC") as render, \
                 patch("hunter350.evidence_pipeline._record_validated_evidence", return_value={
                     "relative_path": "sample-program/record.json", "sha256": "a" * 64,
                     "sequence": 1, "event_hash": "b" * 64,
                 }), \
                 patch("hunter350.evidence_pipeline._provenance_delivery_check", return_value=(True, "VERIFIED")), \
                 patch("hunter350.evidence_pipeline.send_detailed_report") as send:
                validated_count = process_evidence_package(str(path))
        self.assertEqual(validated_count, 1)
        self.assertEqual(render.call_args.kwargs.get("program_url"), "")
        send.assert_called_once()

    def _tamper_first_artifact(self, root: Path, manifest: Path) -> bytes:
        event = json.loads(manifest.read_text(encoding="utf-8").splitlines()[0])
        artifact = root / event["artifacts"][0]["path"]
        original = artifact.read_bytes()
        artifact.write_bytes(original + b"!")
        return original

    def _restore_first_artifact(self, root: Path, manifest: Path, original: bytes) -> None:
        event = json.loads(manifest.read_text(encoding="utf-8").splitlines()[0])
        (root / event["artifacts"][0]["path"]).write_bytes(original)

    def test_live_delivery_withheld_when_prior_artifact_tampered_then_recovers(self):
        # Recording revalidates the ledger chain on append, but artifact
        # files were never re-hashed after recording. Delivery must verify
        # the full provenance (chain + artifacts) before citing hashes in
        # email: tamper between batches withholds the next delivery without
        # losing the record, and restoring the artifact recovers delivery.
        class Memory:
            def __init__(self):
                self.counter = 0
            def record_finding(self, finding):
                self.counter += 1
                return {"fingerprint": f"fp-{self.counter}", "duplicate": False}
            def save(self):
                return None

        def row(title):
            return {
                "url": "https://app.example/api/item",
                "scope_reference": "scope-a",
                "proof_status": "EVIDENCE_CAPTURED",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "evidence_package": {
                    "program": "sample-program",
                    "target": "https://app.example/api/item",
                    "validator": "ssrf",
                    "proof_adapter": "owned_callback_ssrf.v1",
                    "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                    "scope_reference": "scope-a",
                    "title": title,
                },
            }

        scope = {"id": "scope-a", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "app.example",
            "eligible_for_submission": True, "eligible_for_bounty": False,
            "instruction": "", "max_severity": "critical", "reference": "scope-a",
        }}
        good = {"handle": "sample-program", "policy": "automated testing allowed",
                "research_eligible": True}
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "evidence"
            manifest = base / "evidence-provenance.jsonl"
            env = {"HUNTER350_RESEARCH_STATE": str(base / "research.json")}
            patches = [
                patch.dict(os.environ, env),
                patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()),
                patch("hunter350.evidence_pipeline.fetch_program_details", return_value=good),
                patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[scope]),
                patch("hunter350.evidence_pipeline.validate_evidence_package",
                      return_value=SimpleNamespace(reportable=True, status="REPORTABLE",
                                                   validator="ssrf", impact_type="ssrf")),
                patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC"),
                patch("hunter350.evidence_pipeline.send_detailed_report",
                      return_value={"state": "SENT"}),
            ]
            for started in patches:
                started.start()
            try:
                program = {"handle": "sample-program", "policy": "automated testing allowed"}
                first = process_live_evidence_results([row("First proof")], "sample-program", program=program)
                self.assertEqual(first["validated"], 1)
                self.assertTrue(first["email_sent"])
                original = self._tamper_first_artifact(root, manifest)
                second = process_live_evidence_results([row("Second proof")], "sample-program", program=program)
                self.assertEqual(second["validated"], 0)
                self.assertEqual(second["pending"], 1)
                self.assertFalse(second["email_sent"])
                self.assertEqual(second["email_status"], "WITHHELD_PROVENANCE_INTEGRITY_FAILURE")
                self.assertEqual(second["error_type"], "INTEGRITY_FAILURE")
                self._restore_first_artifact(root, manifest, original)
                third = process_live_evidence_results([row("Second proof")], "sample-program", program=program)
                self.assertEqual(third["validated"], 1)
                self.assertTrue(third["email_sent"])
            finally:
                for started in patches:
                    started.stop()

    def test_imported_delivery_withheld_when_prior_artifact_tampered_then_recovers(self):
        class Memory:
            def record_finding(self, finding):
                return {"fingerprint": "test-fingerprint", "disposition": "NEW"}
            def record_run(self, _event, _details):
                return None

        def package(title):
            return {
                "id": title, "title": title,
                "program": "sample-program",
                "target": "https://app.example/api/item",
                "scope_reference": "scope-a",
                "validator": "ssrf",
                "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK",
                "evidence": {"scope_confirmed": True, "policy_allows_test": True},
            }

        scope = {"id": "scope-a", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "app.example",
            "eligible_for_submission": True, "eligible_for_bounty": False,
            "instruction": "", "max_severity": "critical", "reference": "scope-a",
        }}
        good = {"handle": "sample-program",
                "policy": "Automated security testing is permitted.",
                "research_eligible": True, "url": "https://example.test/program"}
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "evidence"
            manifest = base / "evidence-provenance.jsonl"
            env = {"HUNTER350_RESEARCH_STATE": str(base / "research.json")}
            package_path = base / "package.json"
            with patch.dict(os.environ, env), \
                 patch("hunter350.evidence_pipeline.ResearchMemory", return_value=Memory()), \
                 patch("hunter350.evidence_pipeline.fetch_program_details", return_value=good), \
                 patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[scope]), \
                 patch("hunter350.evidence_pipeline.validate_evidence_package",
                       return_value=SimpleNamespace(
                           reportable=True, status="REPORTABLE", validator="ssrf",
                           impact_type="ssrf")), \
                 patch("hunter350.evidence_pipeline.render_poc_report", return_value="PoC"), \
                 patch("hunter350.evidence_pipeline.send_detailed_report",
                       return_value={"state": "SENT"}) as send:
                package_path.write_text(json.dumps({"packages": [package("First proof")]}), encoding="utf-8")
                self.assertEqual(process_evidence_package(str(package_path)), 1)
                send.assert_called_once()
                original = self._tamper_first_artifact(root, manifest)
                package_path.write_text(json.dumps({"packages": [package("Second proof")]}), encoding="utf-8")
                self.assertEqual(process_evidence_package(str(package_path)), 0)
                send.assert_called_once()
                self._restore_first_artifact(root, manifest, original)
                self.assertEqual(process_evidence_package(str(package_path)), 1)
                self.assertEqual(send.call_count, 2)


    # -- Replay / ledger-deletion regressions (real render + outbox) --
    def _genuine_ssrf_package(self, title="Validated SSRF proof",
                              target="https://app.example/api/item"):
        return {
            "program": "sample-program", "target": target, "scope_reference": "scope-a",
            "validator": "ssrf", "title": title, "impact_type": "ssrf",
            "proof_adapter": "owned_callback_ssrf.v1",
            "proof_origin": "RESEARCHER_OWNED_CALLBACK",
            "evidence": {
                "scope_confirmed": True, "policy_allows_test": True, "reproducible": True,
                "actual_security_failure": True, "demonstrated_impact": True,
                "researcher_controlled_data": True, "alternative_explanations_checked": True,
                "evidence_artifact": "two independent researcher callback hits",
                "impact_statement": "Target fetched researcher callback with unique token",
                "reproduction_steps": ["Trigger SSRF parameter with owned callback"],
            },
            "class_proof": {
                "callback_verified": True, "researcher_callback_endpoint": True,
                "unique_correlation_token": True, "callback_event_count": 2,
                "independent_token_matches": 2, "callback_token_sha256": "a" * 64,
                "callback_host": "cb.example", "target_request_count": 2,
                "researcher_callback_owned": True, "local_file_read": False,
                "internal_network_access": False, "third_party_data_accessed": False,
            },
        }

    def _genuine_ssrf_row(self, package):
        return {"url": package["target"], "scope_reference": "scope-a",
                "proof_status": "EVIDENCE_CAPTURED", "proof_adapter": "owned_callback_ssrf.v1",
                "proof_origin": "RESEARCHER_OWNED_CALLBACK", "evidence_package": package}

    def _stable_memory(self):
        class StableMemory:
            def __init__(self):
                self.seen = {}

            def record_finding(self, finding):
                key = hashlib.sha256(
                    f"{finding.get('program')}|{finding.get('target')}|"
                    f"{finding.get('root_cause')}|{finding.get('impact_type')}".encode()
                ).hexdigest()
                if key in self.seen:
                    return {"disposition": "POSSIBLE_DUPLICATE_REVIEW", "fingerprint": key,
                            "seen_count": self.seen[key] + 1}
                self.seen[key] = 1
                return {"disposition": "NEW_FINGERPRINT", "fingerprint": key, "seen_count": 1}

            def save(self):
                return None

            def record_run(self, _event, _details):
                return None

        return StableMemory()

    def _replay_harness(self, directory, sender):
        base = Path(directory)
        scope = {"id": "scope-a", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "app.example",
            "eligible_for_submission": True, "eligible_for_bounty": False,
            "instruction": "", "max_severity": "critical", "reference": "scope-a"}}
        good = {"handle": "sample-program", "policy": "automated testing allowed",
                "research_eligible": True}
        env = {"HUNTER350_RESEARCH_STATE": str(base / "research.json"),
               "HUNTER350_EMAIL_OUTBOX_PATH": str(base / "outbox.sqlite3")}
        patches = [
            patch.dict(os.environ, env),
            patch("hunter350.evidence_pipeline.ResearchMemory",
                  return_value=self._stable_memory()),
            patch("hunter350.evidence_pipeline.fetch_program_details", return_value=good),
            patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[scope]),
            patch("hunter350.alerts._send_detailed_report_now", side_effect=sender),
        ]
        return patches

    def test_replay_of_validated_evidence_does_not_resend_email(self):
        # Identical validated evidence reprocessed (restart/replay) must not
        # produce a second email: rendered bodies differ (timestamp,
        # duplicate disposition), so delivery idempotency is keyed on the
        # provenance event identity.
        sent = []
        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(
                directory, lambda body, subject: sent.append((subject, body)))
            for started in patches:
                started.start()
            try:
                program = {"handle": "sample-program", "policy": "automated testing allowed"}
                pkg = self._genuine_ssrf_package()
                first = process_live_evidence_results(
                    [self._genuine_ssrf_row(pkg)], "sample-program", program=program)
                second = process_live_evidence_results(
                    [self._genuine_ssrf_row(self._genuine_ssrf_package())],
                    "sample-program", program=program)
            finally:
                for started in patches:
                    started.stop()
        self.assertEqual(first["validated"], 1)
        self.assertTrue(first["email_sent"])
        self.assertEqual(second["validated"], 1)
        self.assertEqual(second["email_status"], "SENT")
        self.assertEqual(len(sent), 1)

    def test_uncertain_delivery_is_not_resent_on_replay(self):
        from hunter350.alerts import SMTPDeliveryUncertain

        calls = []

        def uncertain(body, subject):
            calls.append((subject, body))
            raise SMTPDeliveryUncertain("disconnected mid-send")

        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(directory, uncertain)
            for started in patches:
                started.start()
            try:
                program = {"handle": "sample-program", "policy": "automated testing allowed"}
                first = process_live_evidence_results(
                    [self._genuine_ssrf_row(self._genuine_ssrf_package())],
                    "sample-program", program=program)
                second = process_live_evidence_results(
                    [self._genuine_ssrf_row(self._genuine_ssrf_package())],
                    "sample-program", program=program)
            finally:
                for started in patches:
                    started.stop()
        self.assertEqual(first["email_status"], "UNCERTAIN")
        self.assertFalse(first["email_sent"])
        self.assertEqual(second["email_status"], "UNCERTAIN")
        self.assertFalse(second["email_sent"])
        self.assertEqual(len(calls), 1)

    def test_delivery_withheld_when_ledger_deleted_after_recording(self):
        sent = []

        def deleting_record(package, result, duplicate):
            provenance = _record_validated_evidence(package, result, duplicate)
            Path(provenance["manifest_path"]).unlink()
            return provenance

        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(
                directory, lambda body, subject: sent.append((subject, body)))
            patches.append(patch(
                "hunter350.evidence_pipeline._record_validated_evidence",
                side_effect=deleting_record))
            for started in patches:
                started.start()
            try:
                result = process_live_evidence_results(
                    [self._genuine_ssrf_row(self._genuine_ssrf_package())],
                    "sample-program",
                    program={"handle": "sample-program", "policy": "automated testing allowed"})
            finally:
                for started in patches:
                    started.stop()
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["email_status"], "WITHHELD_PROVENANCE_LEDGER_MISSING")
        self.assertFalse(result["email_sent"])
        self.assertEqual(sent, [])

    def test_delivery_withheld_when_ledger_replaced_with_empty_file(self):
        sent = []

        def emptying_record(package, result, duplicate):
            provenance = _record_validated_evidence(package, result, duplicate)
            Path(provenance["manifest_path"]).write_bytes(b"")
            return provenance

        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(
                directory, lambda body, subject: sent.append((subject, body)))
            patches.append(patch(
                "hunter350.evidence_pipeline._record_validated_evidence",
                side_effect=emptying_record))
            for started in patches:
                started.start()
            try:
                result = process_live_evidence_results(
                    [self._genuine_ssrf_row(self._genuine_ssrf_package())],
                    "sample-program",
                    program={"handle": "sample-program", "policy": "automated testing allowed"})
            finally:
                for started in patches:
                    started.stop()
        self.assertEqual(result["validated"], 0)
        self.assertEqual(result["email_status"], "WITHHELD_PROVENANCE_LEDGER_EVENT_MISSING")
        self.assertFalse(result["email_sent"])
        self.assertEqual(sent, [])


    def test_batch_composition_change_does_not_resend_already_sent_finding(self):
        # A alone reaches SENT; A again is not resent; A+B emails only B
        # (A must not ride along merely because the batch key changed);
        # reversed/mixed repeats send nothing further.
        sent = []
        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(
                directory, lambda body, subject: sent.append((subject, body)))
            for started in patches:
                started.start()
            try:
                program = {"handle": "sample-program", "policy": "automated testing allowed"}

                def row(title, target):
                    return self._genuine_ssrf_row(
                        self._genuine_ssrf_package(title=title, target=target))

                def a():
                    return row("Finding A proof", "https://app.example/api/a")

                def b():
                    return row("Finding B proof", "https://app.example/api/b")
                first = process_live_evidence_results([a()], "sample-program", program=program)
                self.assertEqual(first["email_status"], "SENT")
                self.assertEqual(len(sent), 1)
                again = process_live_evidence_results([a()], "sample-program", program=program)
                self.assertEqual(again["email_status"], "SENT")
                self.assertEqual(len(sent), 1)
                combined = process_live_evidence_results(
                    [a(), b()], "sample-program", program=program)
                self.assertEqual(combined["validated"], 2)
                self.assertEqual(combined["email_status"], "SENT")
                self.assertEqual(len(sent), 2)
                self.assertIn("Finding B proof", sent[1][1])
                self.assertNotIn("Finding A proof", sent[1][1])
                reversed_batch = process_live_evidence_results(
                    [b(), a()], "sample-program", program=program)
                self.assertEqual(reversed_batch["email_status"], "SENT")
                self.assertEqual(len(sent), 2)
                mixed = process_live_evidence_results(
                    [a(), b(), a()], "sample-program", program=program)
                self.assertEqual(mixed["email_status"], "SENT")
                self.assertEqual(len(sent), 2)
            finally:
                for started in patches:
                    started.stop()

    def test_batch_composition_uncertain_finding_stays_quarantined(self):
        # A hits SMTP UNCERTAIN; when B later arrives alongside A, only B is
        # emailed and the overall state remains UNCERTAIN. A alone never
        # resends.
        from hunter350.alerts import SMTPDeliveryUncertain

        calls = []
        state = {"uncertain": True}

        def sender(body, subject):
            calls.append((subject, body))
            if state["uncertain"]:
                raise SMTPDeliveryUncertain("disconnected mid-send")

        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(directory, sender)
            for started in patches:
                started.start()
            try:
                program = {"handle": "sample-program", "policy": "automated testing allowed"}

                def row(title, target):
                    return self._genuine_ssrf_row(
                        self._genuine_ssrf_package(title=title, target=target))

                def a():
                    return row("Finding A proof", "https://app.example/api/a")

                def b():
                    return row("Finding B proof", "https://app.example/api/b")
                first = process_live_evidence_results([a()], "sample-program", program=program)
                self.assertEqual(first["email_status"], "UNCERTAIN")
                self.assertFalse(first["email_sent"])
                self.assertEqual(len(calls), 1)
                state["uncertain"] = False
                combined = process_live_evidence_results(
                    [a(), b()], "sample-program", program=program)
                self.assertEqual(combined["validated"], 2)
                self.assertEqual(combined["email_status"], "UNCERTAIN")
                self.assertFalse(combined["email_sent"])
                self.assertEqual(len(calls), 2)
                self.assertIn("Finding B proof", calls[1][1])
                self.assertNotIn("Finding A proof", calls[1][1])
                alone = process_live_evidence_results([a()], "sample-program", program=program)
                self.assertEqual(alone["email_status"], "UNCERTAIN")
                self.assertEqual(len(calls), 2)
            finally:
                for started in patches:
                    started.stop()

    def test_manual_batch_composition_change_does_not_resend_finding(self):
        sent = []
        scope = {"id": "scope-a", "attributes": {
            "asset_type": "DOMAIN", "asset_identifier": "app.example",
            "eligible_for_submission": True, "eligible_for_bounty": False,
            "instruction": "", "max_severity": "critical", "reference": "scope-a"}}
        good = {"handle": "sample-program", "policy": "Automated security testing is permitted.",
                "research_eligible": True, "url": "https://example.test/program"}
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            package_path = base / "package.json"
            env = {"HUNTER350_RESEARCH_STATE": str(base / "research.json"),
                   "HUNTER350_EMAIL_OUTBOX_PATH": str(base / "outbox.sqlite3")}
            patches = [
                patch.dict(os.environ, env),
                patch("hunter350.evidence_pipeline.ResearchMemory",
                      return_value=self._stable_memory()),
                patch("hunter350.evidence_pipeline.fetch_program_details", return_value=good),
                patch("hunter350.evidence_pipeline.fetch_structured_scopes", return_value=[scope]),
                patch("hunter350.alerts._send_detailed_report_now",
                      side_effect=lambda body, subject: sent.append((subject, body))),
            ]
            for started in patches:
                started.start()
            try:
                def write(packages):
                    package_path.write_text(
                        json.dumps({"packages": packages}), encoding="utf-8")

                pkg_a = self._genuine_ssrf_package(
                    title="Manual A proof", target="https://app.example/api/a")
                pkg_b = self._genuine_ssrf_package(
                    title="Manual B proof", target="https://app.example/api/b")
                write([pkg_a])
                self.assertEqual(process_evidence_package(str(package_path)), 1)
                self.assertEqual(len(sent), 1)
                write([pkg_a])
                self.assertEqual(process_evidence_package(str(package_path)), 1)
                self.assertEqual(len(sent), 1)
                write([pkg_a, pkg_b])
                self.assertEqual(process_evidence_package(str(package_path)), 2)
                self.assertEqual(len(sent), 2)
                self.assertIn("Manual B proof", sent[1][1])
                self.assertNotIn("Manual A proof", sent[1][1])
                write([pkg_b, pkg_a])
                self.assertEqual(process_evidence_package(str(package_path)), 2)
                self.assertEqual(len(sent), 2)
            finally:
                for started in patches:
                    started.stop()


    def test_concurrent_workers_same_finding_delivered_once(self):
        # Both workers pass the partition pre-check seeing no queued finding
        # (barrier-synchronized), then race to enqueue different batch
        # compositions containing finding A. The outbox transaction must
        # still deliver A exactly once; B exactly once.
        import threading

        sent = []
        sent_lock = threading.Lock()

        def sender(body, subject):
            with sent_lock:
                sent.append(body)

        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(directory, sender)
            barrier = threading.Barrier(2)
            import hunter350.evidence_pipeline as pipeline

            real_partition = pipeline._already_queued_finding_states

            def racing_partition(hashes):
                states = real_partition(hashes)
                barrier.wait(timeout=15)
                return states

            patches.append(patch.object(
                pipeline, "_already_queued_finding_states",
                side_effect=racing_partition))
            for started in patches:
                started.start()
            try:
                program = {"handle": "sample-program", "policy": "automated testing allowed"}

                def row(title, target):
                    return self._genuine_ssrf_row(
                        self._genuine_ssrf_package(title=title, target=target))

                results = {}

                def worker(name, rows):
                    results[name] = process_live_evidence_results(
                        rows, "sample-program", program=program)

                threads = [
                    threading.Thread(target=worker, args=(
                        "w1", [row("Finding A proof", "https://app.example/api/a")])),
                    threading.Thread(target=worker, args=(
                        "w2", [row("Finding A proof", "https://app.example/api/a"),
                               row("Finding B proof", "https://app.example/api/b")])),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(30)
                    self.assertFalse(thread.is_alive())
            finally:
                for started in patches:
                    started.stop()
        self.assertEqual(results["w1"]["validated"], 1)
        self.assertEqual(results["w2"]["validated"], 2)
        self.assertEqual(sum("Finding A proof" in body for body in sent), 1)
        self.assertEqual(sum("Finding B proof" in body for body in sent), 1)

    def test_concurrent_uncertain_finding_not_resent_by_other_worker(self):
        # Worker 1 queues A and hits SMTP UNCERTAIN. Worker 2 (which passed
        # its pre-check before A's row existed) must conflict transactionally,
        # recompose with only B, and leave A quarantined unsent.
        import threading

        from hunter350.alerts import SMTPDeliveryUncertain
        from hunter350.poc_report import render_poc_report as real_render

        a_settled = threading.Event()
        attempts = []
        attempts_lock = threading.Lock()

        def sender(body, subject):
            with attempts_lock:
                attempts.append(body)
            try:
                if "Finding A proof" in body and "Finding B proof" not in body:
                    raise SMTPDeliveryUncertain("disconnected mid-send")
            finally:
                a_settled.set()

        def gating_render(package, result, duplicate=None, **kwargs):
            outbox_path = Path(os.environ["HUNTER350_EMAIL_OUTBOX_PATH"])
            if str(package.get("title") or "").startswith("Finding B"):
                # Hold worker 2 until worker 1's A delivery has settled out
                # of SENDING (sender raised; deliver_pending then records
                # UNCERTAIN), so enqueue order is deterministic: A first.
                a_settled.wait(timeout=15)
                import time as _time

                from hunter350.email_outbox import outbox_summary

                deadline = _time.monotonic() + 15
                while _time.monotonic() < deadline:
                    if outbox_summary(path=outbox_path)["sending"] == 0:
                        break
                    _time.sleep(0.01)
            return real_render(package, result, duplicate, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            patches = self._replay_harness(directory, sender)
            barrier = threading.Barrier(2)
            import hunter350.evidence_pipeline as pipeline

            real_partition = pipeline._already_queued_finding_states

            def racing_partition(hashes):
                states = real_partition(hashes)
                barrier.wait(timeout=15)
                return states

            patches.append(patch.object(
                pipeline, "_already_queued_finding_states",
                side_effect=racing_partition))
            patches.append(patch.object(
                pipeline, "render_poc_report", side_effect=gating_render))
            for started in patches:
                started.start()
            try:
                program = {"handle": "sample-program", "policy": "automated testing allowed"}

                def row(title, target):
                    return self._genuine_ssrf_row(
                        self._genuine_ssrf_package(title=title, target=target))

                results = {}

                def worker(name, rows):
                    results[name] = process_live_evidence_results(
                        rows, "sample-program", program=program)

                threads = [
                    threading.Thread(target=worker, args=(
                        "w1", [row("Finding A proof", "https://app.example/api/a")])),
                    threading.Thread(target=worker, args=(
                        "w2", [row("Finding A proof", "https://app.example/api/a"),
                               row("Finding B proof", "https://app.example/api/b")])),
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(30)
                    self.assertFalse(thread.is_alive())
            finally:
                for started in patches:
                    started.stop()
        self.assertEqual(results["w1"]["email_status"], "UNCERTAIN")
        self.assertEqual(results["w2"]["email_status"], "UNCERTAIN")
        self.assertFalse(results["w2"]["email_sent"])
        a_attempts = [body for body in attempts if "Finding A proof" in body]
        b_attempts = [body for body in attempts if "Finding B proof" in body]
        self.assertEqual(len(a_attempts), 1)  # the single UNCERTAIN attempt
        self.assertEqual(len(b_attempts), 1)
        self.assertNotIn("Finding A proof", b_attempts[0])


if __name__ == "__main__":
    unittest.main()
