"""Provider routing tests for the FreePI-only maintenance agent."""
import json
import unittest
from unittest.mock import patch

from hunter350 import self_maintenance as maintenance


class SelfMaintenanceProviderTests(unittest.TestCase):
    def test_uses_freepi_as_the_only_configured_provider(self):
        payload = {"summary": "Add safe helper", "changes": []}
        with patch("hunter350.ai_analysis._configured_ai_providers", return_value=([("freepi", "provider-secret", "test-model")], "freepi")), patch("hunter350.ai_analysis._provider_available", return_value=True), patch("hunter350.ai_analysis._call_provider_with_retry", return_value=(json.dumps(payload), 1, {})) as call, patch("hunter350.ai_analysis._clear_provider_failure") as clear:
            result = maintenance._ask_configured_ai("repository context")
        self.assertEqual(result, payload)
        self.assertEqual(call.call_args.args[0], "freepi")
        clear.assert_called_once_with("freepi")

    def test_does_not_fall_back_after_freepi_failure(self):
        with patch("hunter350.ai_analysis._configured_ai_providers", return_value=([("freepi", "first-secret", "first-model")], "freepi")), patch("hunter350.ai_analysis._provider_available", return_value=True), patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=RuntimeError("temporary")), patch("hunter350.ai_analysis._record_provider_failure") as record, patch("hunter350.ai_analysis._clear_provider_failure") as clear, self.assertRaises(maintenance.MaintenanceError):
            maintenance._ask_configured_ai("repository context")
        record.assert_called_once()
        self.assertEqual(record.call_args.args[0], "freepi")
        self.assertEqual(record.call_args.kwargs["key"], "first-secret")
        self.assertEqual(record.call_args.kwargs["model"], "first-model")
        clear.assert_not_called()

    def test_provider_error_message_is_useful_and_redacts_secret(self):
        secret = "provider-secret-value-123"
        with patch.dict("os.environ", {"FREEPI_API_KEY": secret}), patch("hunter350.ai_analysis._configured_ai_providers", return_value=([("freepi", secret, "test-model")], "freepi")), patch("hunter350.ai_analysis._provider_available", return_value=True), patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=AttributeError("missing response field " + secret)), patch("hunter350.ai_analysis._record_provider_failure"), self.assertRaises(maintenance.MaintenanceError) as caught:
            maintenance._ask_configured_ai("repository context")
        self.assertIn("AttributeError", str(caught.exception))
        self.assertIn("missing response field", str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))

    def test_provider_error_redacts_bearer_and_token_shapes(self):
        bearer = "abcdef123456"
        token = "sk-1234567890abcdef123456"
        gh_token = "ghp_1234567890abcdefghij"
        with patch("hunter350.ai_analysis._configured_ai_providers", return_value=([("freepi", "provider-secret", "test-model")], "freepi")), patch("hunter350.ai_analysis._provider_available", return_value=True), patch("hunter350.ai_analysis._call_provider_with_retry", side_effect=AttributeError(f"missing field Bearer {bearer} token {token} gh {gh_token}")), patch("hunter350.ai_analysis._record_provider_failure"), self.assertRaises(maintenance.MaintenanceError) as caught:
            maintenance._ask_configured_ai("repository context")
        message = str(caught.exception)
        self.assertIn("missing field", message)
        for private_value in (bearer, token, gh_token):
            self.assertNotIn(private_value, message)

    def test_no_configured_provider_fails_without_modifying_files(self):
        with patch("hunter350.ai_analysis._configured_ai_providers", return_value=([], "freepi")), self.assertRaises(maintenance.MaintenanceError):
            maintenance._ask_configured_ai("repository context")


if __name__ == "__main__":
    unittest.main()
