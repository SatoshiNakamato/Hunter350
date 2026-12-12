"""Evidence hand-off binding regressions."""
import os
import tempfile
import unittest
from unittest.mock import patch

from hunter350.evidence_pipeline import (
    _endpoint_identity,
    process_live_evidence_results,
)


class EvidencePipelineBindingTests(unittest.TestCase):
    def test_endpoint_identity_ignores_query_but_requires_same_https_origin_and_path(self):
        self.assertEqual(
            _endpoint_identity("https://app.example/api/item?id=one"),
            _endpoint_identity("https://APP.example/api/item?id=two"),
        )
        self.assertIsNone(_endpoint_identity("http://app.example/api/item"))
        self.assertIsNone(_endpoint_identity("https://app.example:8443/api/item"))
        self.assertNotEqual(
            _endpoint_identity("https://app.example/api/item"),
            _endpoint_identity("https://app.example/api/other"),
        )
        self.assertNotEqual(
            _endpoint_identity("https://app.example/api/item"),
            _endpoint_identity("https://other.example/api/item"),
        )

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


if __name__ == "__main__":
    unittest.main()
