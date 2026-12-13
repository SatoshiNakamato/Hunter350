"""Standalone SSRF plans must stop when global or current authorization is absent."""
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

    def test_global_approval_is_required_before_program_or_target_access(self):
        plan = {
            "program_handle": "sample-program",
            "scope_reference": "scope-a",
            "target_url": "https://example.com/fetch?url={{callback_url}}",
            "callback_url_template": "https://callback.example/{{token}}",
            "verifier_url_template": "https://callback.example/verify/{{token}}",
            "researcher_owns_callback_endpoint": True,
        }
        with patch("hunter350.ssrf_validation.load_ssrf_plan", return_value=plan), \
             patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.ssrf_validation.fetch_program_details") as details:
            with self.assertRaises(ValidationError):
                run_ssrf_plan("unused.json")
        details.assert_not_called()


if __name__ == "__main__":
    unittest.main()
