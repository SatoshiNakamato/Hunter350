import json
import unittest
from unittest.mock import patch

from hunter350.validation import (
    ValidationError, anonymous_access_check, load_auth_plan, run_auth_plan,
)


class AuthenticationValidationTests(unittest.TestCase):
    def test_confirms_only_repeated_anonymous_marker_access(self):
        good = lambda digest: {
            "status": 200, "headers": {}, "body_sha256": digest,
            "_body": "H350-SYNTHETIC-123",
        }
        with patch("hunter350.validation._request_once", side_effect=[
            good("a1"), good("o1"), good("a2"), good("o2")
        ]) as request:
            result = anonymous_access_check(
                "https://app.example.test/api/item/123",
                "researcher-owner-token", "H350-SYNTHETIC-123",
            )
        self.assertTrue(result["reproducible"])
        self.assertEqual(result["request_count"], 4)
        self.assertFalse(result["response_bodies_retained"])
        self.assertEqual(request.call_args_list[0].args[1], None)

    def test_owner_marker_missing_does_not_confirm(self):
        with patch("hunter350.validation._request_once", side_effect=[
            {"status": 200, "headers": {}, "body_sha256": "a1", "_body": "H350-SYNTHETIC-123"},
            {"status": 403, "headers": {}, "body_sha256": "o1", "_body": ""},
            {"status": 200, "headers": {}, "body_sha256": "a2", "_body": "H350-SYNTHETIC-123"},
            {"status": 403, "headers": {}, "body_sha256": "o2", "_body": ""},
        ]):
            result = anonymous_access_check(
                "https://app.example.test/api/item/123",
                "researcher-owner-token", "H350-SYNTHETIC-123",
            )
        self.assertFalse(result["reproducible"])

    def test_auth_plan_requires_researcher_owned_private_fixture(self):
        plan = {
            "program_handle": "demo", "scope_reference": "asset-1",
            "target_url": "https://app.example.test/api/items/{{resource_id}}",
            "resource_id": "synthetic-123",
            "expected_synthetic_marker": "H350-SYNTHETIC-123",
            "owner_token_env": "H350_OWNER_TOKEN",
            "researcher_owns_resource": True, "resource_requires_auth": True,
        }
        with patch("hunter350.validation.Path.read_text", return_value=json.dumps(plan)):
            self.assertEqual(load_auth_plan("plan.json")["program_handle"], "demo")
        plan["researcher_owns_resource"] = False
        with patch("hunter350.validation.Path.read_text", return_value=json.dumps(plan)):
            with self.assertRaises(ValidationError):
                load_auth_plan("plan.json")

    def test_unclear_policy_stops_before_scope_fetch(self):
        plan = {
            "program_handle": "demo", "scope_reference": "asset-1",
            "target_url": "https://app.example.test/api/items/{{resource_id}}",
            "resource_id": "synthetic-123",
            "expected_synthetic_marker": "H350-SYNTHETIC-123",
            "owner_token_env": "H350_OWNER_TOKEN",
            "researcher_owns_resource": True, "resource_requires_auth": True,
        }
        with patch("hunter350.validation.discover_programs", return_value=[
            {"handle": "demo", "policy": "Responsible disclosure is welcome."}
        ]), patch("hunter350.validation.fetch_structured_scopes") as scopes:
            with patch("hunter350.validation.load_auth_plan", return_value=plan):
                with self.assertRaises(ValidationError):
                    run_auth_plan("plan.json")
        scopes.assert_not_called()


if __name__ == "__main__":
    unittest.main()
