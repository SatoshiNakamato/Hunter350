import json
import unittest
from unittest.mock import patch

from hunter350 import self_maintenance as maintenance


class SelfMaintenanceProviderTests(unittest.TestCase):
    def test_uses_configured_provider_without_gemini_specific_key(self):
        payload = {"summary": "Add safe helper", "changes": []}
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("groq", "provider-secret", "test-model")], "groq")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._provider_state_path", return_value="/persistent/ai-state.json"), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=(json.dumps(payload), 1, {})) as call, \
             patch("hunter350.ai_analysis._clear_provider_failure") as clear:
            result = maintenance._ask_configured_ai("repository context")
        self.assertEqual(result, payload)
        call.assert_called_once()
        clear.assert_called_once_with("groq")

    def test_fails_over_to_next_configured_provider(self):
        payload = {"summary": "Safe fallback", "changes": []}
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "false"}), \
             patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([
                       ("lebrel", "first-secret", "first-model"),
                       ("groq", "second-secret", "second-model"),
                   ], "auto")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._provider_state_path", return_value="/persistent/ai-state.json"), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   side_effect=[RuntimeError("temporary"), (json.dumps(payload), 1, {})]), \
             patch("hunter350.ai_analysis._record_provider_failure") as record, \
             patch("hunter350.ai_analysis._clear_provider_failure") as clear:
            result = maintenance._ask_configured_ai("repository context")
        self.assertEqual(result, payload)
        record.assert_called_once()
        clear.assert_called_once_with("groq")

    def test_skips_lebrel_without_persistent_quota_state(self):
        payload = {"summary": "Safe fallback", "changes": []}
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([
                       ("lebrel", "first-secret", "first-model"),
                       ("groq", "second-secret", "second-model"),
                   ], "auto")), \
             patch("hunter350.ai_analysis._provider_state_path", return_value=""), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=(json.dumps(payload), 1, {})) as call:
            result = maintenance._ask_configured_ai("repository context")
        self.assertEqual(result, payload)
        self.assertEqual(call.call_args.args[0], "groq")

    def test_skips_lebrel_on_ephemeral_github_runner_even_if_path_exists(self):
        payload = {"summary": "Safe fallback", "changes": []}
        with patch.dict("os.environ", {"GITHUB_ACTIONS": "true"}, clear=False), \
             patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([
                       ("lebrel", "first-secret", "first-model"),
                       ("groq", "second-secret", "second-model"),
                   ], "auto")), \
             patch("hunter350.ai_analysis._provider_state_path", return_value="/tmp/ai-state.json"), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=(json.dumps(payload), 1, {})) as call:
            result = maintenance._ask_configured_ai("repository context")
        self.assertEqual(result, payload)
        self.assertEqual(call.call_args.args[0], "groq")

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
