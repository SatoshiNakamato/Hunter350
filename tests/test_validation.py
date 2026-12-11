import unittest
from unittest.mock import patch
from hunter350.validation import ValidationError, differential_check, load_plan


class ValidationTests(unittest.TestCase):
    def test_plan_requires_two_distinct_env_names_and_placeholder(self):
        plan = {
            "program_handle": "example", "scope_url": "https://hackerone.com/example",
            "scope_reference": "1", "target_url": "https://example.com/api/items/{{resource_id_b}}",
            "resource_id_b": "synthetic-1", "expected_synthetic_marker": "H350-SYNTHETIC-123",
            "account_a_token_env": "ACCOUNT_A_TOKEN", "account_b_token_env": "ACCOUNT_B_TOKEN",
        }
        with patch("hunter350.validation.Path.read_text", return_value=__import__("json").dumps(plan)):
            self.assertEqual(load_plan("plan.json")["program_handle"], "example")
        plan["account_b_token_env"] = "ACCOUNT_A_TOKEN"
        with patch("hunter350.validation.Path.read_text", return_value=__import__("json").dumps(plan)):
            with self.assertRaises(ValidationError):
                load_plan("plan.json")

    @patch("hunter350.validation._request_once")
    def test_only_confirms_when_both_accounts_and_marker_match(self, request):
        request.side_effect = [
            {"status": 200, "headers": {}, "body_sha256": "a", "marker_present": False, "_body": "H350-SYNTHETIC-123"},
            {"status": 200, "headers": {}, "body_sha256": "b", "marker_present": False, "_body": "H350-SYNTHETIC-123"},
        ]
        result = differential_check("https://example.com/api/item/1", "token-a", "token-b", "H350-SYNTHETIC-123")
        self.assertEqual(result["status"], "CONFIRMED_CROSS_ACCOUNT_READ")
        self.assertFalse(result["response_bodies_retained"])

    @patch("hunter350.validation._request_once")
    def test_denied_account_a_is_not_confirmed(self, request):
        request.side_effect = [
            {"status": 403, "headers": {}, "body_sha256": "a", "_body": ""},
            {"status": 200, "headers": {}, "body_sha256": "b", "_body": "H350-SYNTHETIC-123"},
        ]
        result = differential_check("https://example.com/api/item/1", "token-a", "token-b", "H350-SYNTHETIC-123")
        self.assertEqual(result["status"], "NOT_CONFIRMED")


if __name__ == "__main__":
    unittest.main()
