"""Provider routing tests for the FreePI/Groq-only maintenance agent."""
import json
import unittest
from unittest.mock import patch

from hunter350 import self_maintenance as maintenance


class SelfMaintenanceProviderTests(unittest.TestCase):
    def test_uses_freepi_as_primary_configured_provider(self):
        payload = {"summary": "Add safe helper", "changes": []}
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "provider-secret", "test-model"),
                                  ("groq", "fallback-secret", "fallback-model")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=(json.dumps(payload), 1, {})) as call, \
             patch("hunter350.ai_analysis._clear_provider_failure") as clear:
            result = maintenance._ask_configured_ai("repository context")
        self.assertEqual(result, payload)
        self.assertEqual(call.call_args.args[0], "freepi")
        clear.assert_called_once_with("freepi")

    def test_fails_over_from_freepi_to_groq(self):
        payload = {"summary": "Safe fallback", "changes": []}
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "first-secret", "first-model"),
                                  ("groq", "second-secret", "second-model")], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   side_effect=[RuntimeError("temporary"), (json.dumps(payload), 1, {})]), \
             patch("hunter350.ai_analysis._record_provider_failure") as record, \
             patch("hunter350.ai_analysis._clear_provider_failure") as clear:
            result = maintenance._ask_configured_ai("repository context")
        self.assertEqual(result, payload)
        record.assert_called_once()
        self.assertEqual(record.call_args.args[0], "freepi")
        clear.assert_called_once_with("groq")

    def test_provider_error_message_is_useful_and_redacts_secret(self):
        secret = "provider-secret-value-123"
        with patch.dict("os.environ", {"GROQ_API_KEY": secret}), \
             patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("groq", secret, "test-model")], "groq")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   side_effect=AttributeError("missing response field " + secret)), \
             patch("hunter350.ai_analysis._record_provider_failure"), \
             self.assertRaises(maintenance.MaintenanceError) as caught:
            maintenance._ask_configured_ai("repository context")
        self.assertIn("AttributeError", str(caught.exception))
        self.assertIn("missing response field", str(caught.exception))
        self.assertNotIn(secret, str(caught.exception))

    def test_no_configured_provider_fails_without_modifying_files(self):
        with patch("hunter350.ai_analysis._configured_ai_providers", return_value=([], "auto")):
            with self.assertRaises(maintenance.MaintenanceError):
                maintenance._ask_configured_ai("repository context")


if __name__ == "__main__":
    unittest.main()
