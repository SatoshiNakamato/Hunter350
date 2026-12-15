"""Standalone synthetic authorization validators must honor live authorization gates."""
import os
import unittest
from unittest.mock import patch

from hunter350.validation import (
    ValidationError,
    _request_once,
    run_auth_plan,
    run_validation_plan_data,
)


class ValidationAuthorizationTests(unittest.TestCase):
    def test_request_is_not_sent_when_authorization_is_revoked(self):
        with patch("hunter350.validation.safe_https_opener") as opener:
            with self.assertRaises(ValidationError):
                _request_once("https://example.com/resource", None, lambda: False)
        opener.assert_not_called()

    def test_auth_plan_requires_global_approval_before_program_access(self):
        plan = {
            "program_handle": "sample-program", "scope_reference": "scope-a",
            "target_url": "https://example.com/resource/{{resource_id}}",
            "resource_id": "owned-resource", "owner_token_env": "H350_OWNER_TOKEN",
            "expected_synthetic_marker": "owned-marker",
        }
        with patch("hunter350.validation.load_auth_plan", return_value=plan), \
             patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.validation.fetch_program_details") as details:
            with self.assertRaises(ValidationError):
                run_auth_plan("unused.json")
        details.assert_not_called()

    def test_two_account_plan_requires_global_approval_before_program_access(self):
        plan = {
            "program_handle": "sample-program", "scope_reference": "scope-a",
            "target_url": "https://example.com/resource/{{resource_id_b}}",
            "resource_id_b": "owned-resource", "account_a_token_env": "H350_A",
            "account_b_token_env": "H350_B", "expected_synthetic_marker": "owned-marker",
            "vulnerability_class": "idor",
        }
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.validation.fetch_program_details") as details:
            with self.assertRaises(ValidationError):
                run_validation_plan_data(plan)
        details.assert_not_called()


if __name__ == "__main__":
    unittest.main()
