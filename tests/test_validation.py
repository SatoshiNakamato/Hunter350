import json
import unittest
from unittest.mock import patch

from hunter350.validation import (
    ValidationError, load_plan, single_account_boundary_check,
)


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.plan = {
            "program_handle": "example",
            "scope_reference": "scope-1",
            "target_url": "https://example.com/api/items/{{resource_id}}",
            "resource_id": "researcher-owned-123",
            "expected_synthetic_marker": "H350-SYNTHETIC-123",
            "token_env": "HUNTER350_TEST_TOKEN",
        }

    def test_plan_uses_one_token_and_resource_placeholder(self):
        with patch("hunter350.validation.Path.read_text", return_value=json.dumps(self.plan)):
            self.assertEqual(load_plan("plan.json")["token_env"], "HUNTER350_TEST_TOKEN")

    def test_plan_rejects_old_two_account_schema(self):
        old = dict(self.plan)
        old.pop("token_env")
        old["account_a_token_env"] = "ACCOUNT_A_TOKEN"
        old["account_b_token_env"] = "ACCOUNT_B_TOKEN"
        with patch("hunter350.validation.Path.read_text", return_value=json.dumps(old)):
            with self.assertRaises(ValidationError):
                load_plan("plan.json")

    @patch("hunter350.validation._request_once")
    def test_confirms_only_when_owner_and_anonymous_receive_marker(self, request):
        request.side_effect = [
            {"status": 200, "headers": {}, "body_sha256": "a", "_body": "H350-SYNTHETIC-123"},
            {"status": 200, "headers": {}, "body_sha256": "b", "_body": "H350-SYNTHETIC-123"},
        ]
        result = single_account_boundary_check(
            "https://example.com/api/item/1", "one-researcher-token", "H350-SYNTHETIC-123"
        )
        self.assertEqual(result["status"], "CONFIRMED_UNAUTHENTICATED_READ")
        self.assertEqual(request.call_count, 2)
        request.assert_any_call("https://example.com/api/item/1", None)
        self.assertFalse(result["response_bodies_retained"])

    @patch("hunter350.validation._request_once")
    def test_denied_anonymous_request_is_not_confirmed(self, request):
        request.side_effect = [
            {"status": 200, "headers": {}, "body_sha256": "a", "_body": "H350-SYNTHETIC-123"},
            {"status": 401, "headers": {}, "body_sha256": "b", "_body": "login"},
        ]
        result = single_account_boundary_check(
            "https://example.com/api/item/1", "one-researcher-token", "H350-SYNTHETIC-123"
        )
        self.assertEqual(result["status"], "NOT_CONFIRMED")

    @patch("hunter350.validation._request_once")
    def test_marker_mismatch_is_not_confirmed(self, request):
        request.side_effect = [
            {"status": 200, "headers": {}, "body_sha256": "a", "_body": "H350-SYNTHETIC-123"},
            {"status": 200, "headers": {}, "body_sha256": "b", "_body": "different content"},
        ]
        result = single_account_boundary_check(
            "https://example.com/api/item/1", "one-researcher-token", "H350-SYNTHETIC-123"
        )
        self.assertEqual(result["status"], "NOT_CONFIRMED")


if __name__ == "__main__":
    unittest.main()
