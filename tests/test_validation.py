import unittest
from unittest.mock import patch
from hunter350.validation import ValidationError, differential_check, load_plan, run_validation_plan_data

class ValidationTests(unittest.TestCase):
    def plan(self):
        return {
            "program_handle":"example","scope_url":"https://hackerone.com/example",
            "scope_reference":"1","target_url":"https://example.com/api/items/{{resource_id_b}}",
            "resource_id_b":"synthetic-1","expected_synthetic_marker":"H350-SYNTHETIC-123",
            "account_a_token_env":"ACCOUNT_A_TOKEN","account_b_token_env":"ACCOUNT_B_TOKEN",
            "accounts_are_distinct_researcher_owned":True,
        }
    def test_plan_requires_distinct_researcher_owned_accounts(self):
        plan=self.plan()
        with patch("hunter350.validation.Path.read_text",return_value=__import__("json").dumps(plan)):
            self.assertEqual(load_plan("plan.json")["program_handle"],"example")
        plan["accounts_are_distinct_researcher_owned"]=False
        with patch("hunter350.validation.Path.read_text",return_value=__import__("json").dumps(plan)):
            with self.assertRaises(ValidationError): load_plan("plan.json")
    @patch("hunter350.validation._request_once")
    def test_confirms_only_when_both_distinct_accounts_retrieve_marker_twice(self, request):
        request.side_effect=[
            {"status":200,"headers":{},"body_sha256":"a1","_body":"H350-SYNTHETIC-123"},
            {"status":200,"headers":{},"body_sha256":"b1","_body":"H350-SYNTHETIC-123"},
            {"status":200,"headers":{},"body_sha256":"a2","_body":"H350-SYNTHETIC-123"},
            {"status":200,"headers":{},"body_sha256":"b2","_body":"H350-SYNTHETIC-123"},
        ]
        result=differential_check("https://example.com/api/item/1","token-a","token-b","H350-SYNTHETIC-123")
        self.assertEqual(result["status"],"CONFIRMED_CROSS_ACCOUNT_READ")
        self.assertEqual(result["request_count"],4)
        self.assertTrue(result["reproducible"])
        self.assertFalse(result["response_bodies_retained"])
    @patch("hunter350.validation._request_once")
    def test_denied_unrelated_account_is_not_confirmed(self, request):
        request.side_effect=[
            {"status":403,"headers":{},"body_sha256":"a1","_body":""},
            {"status":200,"headers":{},"body_sha256":"b1","_body":"H350-SYNTHETIC-123"},
            {"status":403,"headers":{},"body_sha256":"a2","_body":""},
            {"status":200,"headers":{},"body_sha256":"b2","_body":"H350-SYNTHETIC-123"},
        ]
        result=differential_check("https://example.com/api/item/1","token-a","token-b","H350-SYNTHETIC-123")
        self.assertEqual(result["status"],"NOT_CONFIRMED")
        self.assertFalse(result["reproducible"])


    def test_unclear_policy_blocks_validation_before_scope_fetch(self):
        plan = self.plan()
        program = {"handle": "example", "policy": "The program welcomes responsible disclosure."}
        with patch("hunter350.validation.discover_programs", return_value=[program]), \
             patch("hunter350.validation.fetch_structured_scopes") as scopes:
            with self.assertRaises(ValidationError):
                run_validation_plan_data(plan)
        scopes.assert_not_called()

    def test_prior_approval_policy_cannot_be_bypassed_by_environment_flag(self):
        plan = self.plan()
        program = {"handle": "example", "policy": "Prior written approval is required for automated security testing."}
        with patch.dict("os.environ", {"HUNTER350_PRIOR_APPROVAL_CONFIRMED": "true"}), \
             patch("hunter350.validation.discover_programs", return_value=[program]), \
             patch("hunter350.validation.fetch_structured_scopes") as scopes:
            with self.assertRaises(ValidationError):
                run_validation_plan_data(plan)
        scopes.assert_not_called()

if __name__=="__main__": unittest.main()
