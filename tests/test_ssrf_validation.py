import json
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from hunter350.ssrf_validation import (
    ValidationError, _NoRedirect, load_ssrf_plan, run_ssrf_plan,
)


class SSRFPlanTests(unittest.TestCase):
    def plan(self):
        return {
            "program_handle": "test-program",
            "scope_reference": "scope-123",
            "target_url": "https://in-scope.example/fetch?url={{callback_url}}",
            "callback_url_template": "https://researcher-callback.example/hit/{{token}}",
            "verifier_url_template": "https://researcher-callback.example/events/{{token}}",
            "researcher_owns_callback_endpoint": True,
        }

    def write_plan(self, value):
        handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False)
        json.dump(value, handle)
        handle.close()
        self.addCleanup(lambda: __import__("os").unlink(handle.name))
        return handle.name

    def test_requires_explicit_callback_ownership(self):
        plan = self.plan()
        plan["researcher_owns_callback_endpoint"] = False
        with self.assertRaises(ValidationError):
            load_ssrf_plan(self.write_plan(plan))

    def test_requires_exact_callback_and_target_placeholders(self):
        plan = self.plan()
        plan["target_url"] = "https://in-scope.example/fetch"
        with self.assertRaises(ValidationError):
            load_ssrf_plan(self.write_plan(plan))

    def test_redirects_are_never_followed(self):
        self.assertIsNone(_NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example"))

    @patch("hunter350.ssrf_validation.process_evidence_package", create=True)
    @patch("hunter350.evidence_pipeline.process_evidence_package")
    @patch("hunter350.ssrf_validation.time.sleep")
    @patch("hunter350.ssrf_validation._get")
    @patch("hunter350.ssrf_validation._public_origin", return_value=("https", "researcher-callback.example", 443))
    @patch("hunter350.ssrf_validation.url_is_in_scope", return_value=True)
    @patch("hunter350.ssrf_validation.scope_asset_from_api")
    @patch("hunter350.ssrf_validation.fetch_structured_scopes", return_value=[{"id": "scope-123"}])
    @patch("hunter350.ssrf_validation.discover_programs", return_value=[{
        "handle": "test-program", "policy": "Automated security testing is permitted"
    }])
    @patch("hunter350.ssrf_validation.secrets.token_urlsafe", return_value="unique-test-token")
    def test_exact_callback_token_confirms_and_evidence_is_processed(
        self, token, programs, scopes, asset_parser, in_scope, origin, get, sleep,
        pipeline, unused_pipeline_patch
    ):
        asset_parser.return_value = SimpleNamespace(
            eligible_for_submission=True, eligible_for_bounty=True,
            scope_reference="scope-123", instruction=""
        )
        get.side_effect = [
            (200, b"target accepted"),
            (200, json.dumps({"events": [{"token": "unique-test-token"}]}).encode()),
        ]
        path = self.write_plan(self.plan())
        self.assertEqual(run_ssrf_plan(path), 0)
        self.assertEqual(get.call_count, 2)
        package_path = pipeline.call_args.args[0]
        self.assertTrue(package_path)
        self.assertEqual(sleep.call_count, 0)

    @patch("hunter350.evidence_pipeline.process_evidence_package")
    @patch("hunter350.ssrf_validation.time.sleep")
    @patch("hunter350.ssrf_validation._get", side_effect=[(200, b"ok"), (200, b'{"events":[]}'), (200, b'{"events":[]}'), (200, b'{"events":[]}')])
    @patch("hunter350.ssrf_validation._public_origin", return_value=("https", "researcher-callback.example", 443))
    @patch("hunter350.ssrf_validation.url_is_in_scope", return_value=True)
    @patch("hunter350.ssrf_validation.scope_asset_from_api")
    @patch("hunter350.ssrf_validation.fetch_structured_scopes", return_value=[{"id": "scope-123"}])
    @patch("hunter350.ssrf_validation.discover_programs", return_value=[{
        "handle": "test-program", "policy": "Automated security testing is permitted"
    }])
    @patch("hunter350.ssrf_validation.secrets.token_urlsafe", return_value="unique-test-token")
    def test_missing_callback_never_claims_confirmation(
        self, token, programs, scopes, asset_parser, in_scope, origin, get, sleep, pipeline
    ):
        asset_parser.return_value = SimpleNamespace(
            eligible_for_submission=True, eligible_for_bounty=True,
            scope_reference="scope-123", instruction=""
        )
        path = self.write_plan(self.plan())
        self.assertEqual(run_ssrf_plan(path), 0)
        self.assertEqual(get.call_count, 4)
        package_file = pipeline.call_args.args[0]
        package = json.load(open(package_file, encoding="utf-8"))
        finding = package["packages"][0]
        self.assertFalse(finding["class_proof"]["callback_verified"])
        self.assertFalse(finding["evidence"]["demonstrated_impact"])
        self.assertNotIn("unique-test-token", repr(finding))


if __name__ == "__main__":
    unittest.main()
