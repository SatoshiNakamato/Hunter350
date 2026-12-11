import json
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from hunter350.ssrf_validation import ValidationError, _NoRedirect, load_ssrf_plan, run_ssrf_plan


class SSRFPlanTests(unittest.TestCase):
    def setUp(self):
        self.plan = {
            "program_handle": "test-program",
            "scope_reference": "scope-123",
            "target_url": "https://in-scope.example/fetch?url={{callback_url}}",
            "callback_url_template": "https://researcher-callback.example/hit/{{token}}",
            "verifier_url_template": "https://researcher-callback.example/events/{{token}}",
            "researcher_owns_callback_endpoint": True,
        }
        self.path = tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False).name
        self.addCleanup(lambda: os.path.exists(self.path) and os.unlink(self.path))

    def write_plan(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(self.plan, handle)
        return self.path

    def test_requires_explicit_callback_ownership(self):
        self.plan["researcher_owns_callback_endpoint"] = False
        with self.assertRaises(ValidationError):
            load_ssrf_plan(self.write_plan())

    def test_requires_callback_url_placeholder(self):
        self.plan["target_url"] = "https://in-scope.example/fetch"
        with self.assertRaises(ValidationError):
            load_ssrf_plan(self.write_plan())

    def test_redirects_are_not_followed(self):
        self.assertIsNone(_NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example"))

    def run_with_mocked_network(self, verifier_bodies, *, redirector=False):
        captured = {}
        def capture_package(path):
            with open(path, encoding="utf-8") as handle:
                captured["package"] = json.load(handle)
        asset = SimpleNamespace(eligible_for_submission=True, eligible_for_bounty=True,
                                scope_reference="scope-123", instruction="")
        if redirector:
            self.plan["redirector_url_template"] = "https://in-scope.example/redirect?next={{callback_url}}"
            self.plan["redirector_scope_reference"] = "scope-123"
        responses = [(200, b"target accepted")] + [(200, body) for body in verifier_bodies]
        with (
            patch("hunter350.ssrf_validation.discover_programs", return_value=[
                {"handle":"test-program", "policy":"Automated security testing is permitted"}]),
            patch("hunter350.ssrf_validation.fetch_structured_scopes", return_value=[{"id":"scope-123"}]),
            patch("hunter350.ssrf_validation.scope_asset_from_api", return_value=asset),
            patch("hunter350.ssrf_validation.url_is_in_scope", return_value=True),
            patch("hunter350.ssrf_validation._public_origin", return_value=("https","researcher-callback.example",443)),
            patch("hunter350.ssrf_validation.secrets.token_urlsafe", return_value="unique-test-token"),
            patch("hunter350.ssrf_validation._get", side_effect=responses) as get,
            patch("hunter350.ssrf_validation.time.sleep"),
            patch("hunter350.evidence_pipeline.process_evidence_package", side_effect=capture_package),
        ):
            run_ssrf_plan(self.write_plan())
        return captured["package"], get.call_count
    def test_exact_callback_token_confirms(self):
        package, calls = self.run_with_mocked_network([
            json.dumps({"events":[{"token":"unique-test-token"}]}).encode()
        ])
        finding = package["packages"][0]
        self.assertEqual(calls, 2)
        self.assertTrue(finding["class_proof"]["callback_verified"])
        self.assertTrue(finding["evidence"]["demonstrated_impact"])
        self.assertNotIn("unique-test-token", repr(finding))

    def test_redirector_chain_is_scope_checked_and_reported_when_callback_confirms(self):
        package, calls = self.run_with_mocked_network([
            json.dumps({"events":[{"token":"unique-test-token"}]}).encode()
        ], redirector=True)
        finding = package["packages"][0]
        self.assertEqual(calls, 2)
        self.assertIn("open-redirect chain", finding["title"])
        self.assertTrue(finding["class_proof"]["redirect_chain_verified"])
        self.assertIn("redirect-chain=yes", finding["evidence"]["evidence_artifact"])
        self.assertTrue(finding["evidence"]["demonstrated_impact"])

    def test_absent_or_wrong_callback_token_is_not_proof(self):
        package, calls = self.run_with_mocked_network([
            json.dumps({"events":[{"token":"different-token"}]}).encode()
        ] * 3)
        finding = package["packages"][0]
        self.assertEqual(calls, 4)
        self.assertFalse(finding["class_proof"]["callback_verified"])
        self.assertFalse(finding["evidence"]["demonstrated_impact"])
        self.assertNotIn("unique-test-token", repr(finding))


if __name__ == "__main__":
    unittest.main()
