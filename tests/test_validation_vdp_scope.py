"""Legacy validation adapters must accept submission-eligible VDP assets."""
import os
import unittest

from hunter350.scope import ScopedAsset
from hunter350.validation import _asset_matches_submission_scope


class ValidationVDPScopeTests(unittest.TestCase):
    def setUp(self):
        self.asset = ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="high",
            scope_reference="scope-vdp",
            program_handle="sample-program",
        )

    def test_two_account_idor_package_has_registered_adapter_and_validator(self):
        import json
        from pathlib import Path
        from unittest.mock import patch

        from hunter350.validation import run_validation_plan_data
        captured = {}
        def capture(path):
            captured.update(json.loads(Path(path).read_text(encoding="utf-8")))
        account_a = {"status": 200, "marker_present": True, "body_bytes": 20,
                     "body_sha256": "a" * 64, "headers": {},
                     "authorization_header_present": True}
        account_b = {"status": 200, "marker_present": True, "body_bytes": 20,
                     "body_sha256": "b" * 64, "headers": {},
                     "authorization_header_present": True}
        pairs = [{"account_a": account_a, "account_b": account_b}] * 2
        plan = {
            "program_handle": "sample-program",
            "scope_url": "https://example.com",
            "scope_reference": "scope-vdp",
            "target_url": "https://example.com/app/{{resource_id_b}}",
            "resource_id_b": "synthetic-id",
            "expected_synthetic_marker": "SYNTHETIC-MARKER-123",
            "account_a_token_env": "TEST_ACCOUNT_A",
            "account_b_token_env": "TEST_ACCOUNT_B",
            "accounts_are_distinct_researcher_owned": True,
            "vulnerability_class": "idor",
        }
        with patch("hunter350.validation.fetch_program_details", return_value={
                 "handle": "sample-program", "research_eligible": True,
                 "policy": "automated testing is allowed"}), \
             patch("hunter350.validation.activity_policy_allows", return_value=True), \
             patch("hunter350.validation.ScopeAuthorizationGuard", return_value=lambda **kwargs: True), \
             patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"}), \
             patch("hunter350.validation.fetch_structured_scopes", return_value=[{}]), \
             patch("hunter350.validation.scope_asset_from_api", return_value=self.asset), \
             patch("hunter350.validation._asset_matches_submission_scope", return_value=True), \
             patch("hunter350.validation.differential_check", return_value={
                 "status": "CONFIRMED_CROSS_ACCOUNT_READ", "account_a": account_a,
                 "account_b": account_b, "repeated_pairs": pairs,
                 "reproducible": True, "request_count": 4}), \
             patch("hunter350.evidence_pipeline.process_evidence_package", side_effect=capture):
            self.assertEqual(run_validation_plan_data(
                plan, token_a_override="test-account-a", token_b_override="test-account-b"
            ), 0)
        item = captured["packages"][0]
        self.assertEqual(item["validator"], "idor")
        self.assertEqual(item["proof_adapter"], "owned_synthetic_authorization.v1")
        self.assertEqual(item["proof_origin"], "RESEARCHER_OWNED_SYNTHETIC_RESOURCE")
        from hunter350.validators import validate_evidence_package
        checked = validate_evidence_package(item)
        self.assertTrue(checked.reportable, checked.reasons)

    def test_anonymous_api_exposure_package_has_validator_and_adapter_metadata(self):
        import json
        import os
        from pathlib import Path
        from unittest.mock import patch

        from hunter350.validation import run_auth_plan
        captured = {}
        def capture(path):
            captured.update(json.loads(Path(path).read_text(encoding="utf-8")))
        anonymous = {"status": 200, "marker_present": True, "body_bytes": 20,
                     "body_sha256": "a" * 64, "headers": {},
                     "authorization_header_present": False}
        owner = {"status": 200, "marker_present": True, "body_bytes": 20,
                 "body_sha256": "b" * 64, "headers": {},
                 "authorization_header_present": True}
        plan = {
            "program_handle": "sample-program", "scope_reference": "scope-vdp",
            "target_url": "https://example.com/app/{{resource_id}}",
            "resource_id": "synthetic-id",
            "expected_synthetic_marker": "SYNTHETIC-MARKER-456",
            "owner_token_env": "H350_OWNER_TOKEN",
            "researcher_owns_resource": True, "resource_requires_auth": True,
        }
        with patch("hunter350.validation.load_auth_plan", return_value=plan), \
             patch("hunter350.validation.fetch_program_details", return_value={
                 "handle": "sample-program", "research_eligible": True,
                 "policy": "automated testing is allowed"}), \
             patch("hunter350.validation.activity_policy_allows", return_value=True), \
             patch("hunter350.validation.ScopeAuthorizationGuard", return_value=lambda **kwargs: True), \
             patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "true"}), \
             patch("hunter350.validation.fetch_structured_scopes", return_value=[{}]), \
             patch("hunter350.validation.scope_asset_from_api", return_value=self.asset), \
             patch("hunter350.validation._asset_matches_submission_scope", return_value=True), \
             patch("hunter350.validation.anonymous_access_check", return_value={
                 "reproducible": True, "status": "CONFIRMED_UNAUTHENTICATED_ACCESS",
                 "pairs": [{"anonymous": anonymous, "owner": owner}] * 2,
                 "request_count": 4}), \
             patch("hunter350.evidence_pipeline.process_evidence_package", side_effect=capture), \
             patch.dict(os.environ, {"H350_OWNER_TOKEN": "test-owner-account"}):
            self.assertEqual(run_auth_plan("unused-plan.json"), 0)
        item = captured["packages"][0]
        self.assertEqual(item["validator"], "api_exposure")
        self.assertEqual(item["proof_adapter"], "owned_synthetic_authorization.v1")
        self.assertEqual(item["proof_origin"], "RESEARCHER_OWNED_SYNTHETIC_RESOURCE")
        from hunter350.validators import validate_evidence_package
        checked = validate_evidence_package(item)
        self.assertTrue(checked.reportable, checked.reasons)

    def test_vdp_asset_is_eligible_when_submission_scope_matches(self):
        self.assertTrue(_asset_matches_submission_scope(
            self.asset, "https://example.com/app/api", "scope-vdp",
            "automated testing is allowed",
        ))
        self.assertFalse(_asset_matches_submission_scope(
            self.asset, "https://example.com/app/api", "scope-vdp",
        ))

    def test_wrong_scope_or_out_of_scope_target_is_rejected(self):
        self.assertFalse(_asset_matches_submission_scope(
            self.asset, "https://example.com/app/api", "different-scope"
        ))
        self.assertFalse(_asset_matches_submission_scope(
            self.asset, "https://outside.example/api", "scope-vdp"
        ))

    def test_non_submission_eligible_asset_is_rejected_even_if_bounty_eligible(self):
        from dataclasses import replace
        asset = replace(self.asset, eligible_for_submission=False, eligible_for_bounty=True)
        self.assertFalse(_asset_matches_submission_scope(
            asset, "https://example.com/app/api", "scope-vdp"
        ))


if __name__ == "__main__":
    unittest.main()
