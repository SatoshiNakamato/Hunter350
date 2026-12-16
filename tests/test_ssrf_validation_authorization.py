"""Standalone SSRF plans must honor current program policy and exact scope."""
import os
import unittest
from unittest.mock import patch

from hunter350.ssrf_validation import ValidationError, _get, run_ssrf_plan


class SSRFPlanAuthorizationTests(unittest.TestCase):
    def test_request_is_not_sent_when_authorization_callback_denies(self):
        with patch("hunter350.ssrf_validation.safe_https_opener") as opener:
            with self.assertRaises(ValidationError):
                _get("https://example.com/fetch", authorization_check=lambda: False)
        opener.assert_not_called()

    def test_obsolete_global_toggle_does_not_block_policy_and_scope_checks(self):
        plan = {
            "program_handle": "sample-program",
            "scope_reference": "scope-a",
            "target_url": "https://example.com/fetch?url={{callback_url}}",
            "callback_url_template": "https://callback.example/{{token}}",
            "verifier_url_template": "https://callback.example/verify/{{token}}",
            "researcher_owns_callback_endpoint": True,
        }
        program = {
            "handle": "sample-program", "research_eligible": True,
            "policy": "automated testing is permitted",
        }
        with patch("hunter350.ssrf_validation.load_ssrf_plan", return_value=plan), \
             patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.ssrf_validation.fetch_program_details", return_value=program) as details, \
             patch("hunter350.ssrf_validation._public_origin", return_value="https://callback.example"), \
             patch("hunter350.ssrf_validation.fetch_structured_scopes", return_value=[]) as scopes:
            with self.assertRaisesRegex(ValidationError, "current eligible structured scope"):
                run_ssrf_plan("unused.json")
        details.assert_called_once_with("sample-program")
        scopes.assert_called_once_with("sample-program")


if __name__ == "__main__":
    unittest.main()
