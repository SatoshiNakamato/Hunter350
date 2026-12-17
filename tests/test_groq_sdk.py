"""Groq SDK transport and operator preflight tests; no live provider calls.""" 
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from hunter350 import ai_analysis


class GroqSDKTests(unittest.TestCase):
    def test_operator_preflight_uses_environment_key_and_responses_api(self):
        fake = SimpleNamespace(
            status="completed", incomplete_details=None, output_text="HOTD0G_GROQ_OK"
        )
        with patch.dict(os.environ, {
            "GROQ_API_KEY": "test-secret",
            "GROQ_MODEL": "openai/gpt-oss-20b",
        }), patch("hunter350.ai_analysis.OpenAI") as sdk:
            sdk.return_value.responses.create.return_value = fake
            result = ai_analysis.test_groq_connection()

        self.assertIn("Groq API test passed", result)
        self.assertIn("openai/gpt-oss-20b", result)
        sdk.assert_called_once_with(
            api_key="test-secret",
            base_url="https://api.groq.com/openai/v1",
            timeout=30.0,
            max_retries=0,
        )
        sdk.return_value.responses.create.assert_called_once_with(
            model="openai/gpt-oss-20b",
            input="Reply with exactly this text and nothing else: HOTD0G_GROQ_OK",
            max_output_tokens=32,
        )

    def test_combined_preflight_calls_both_configured_providers(self):
        with patch.dict(os.environ, {
            "FREEPI_API_KEY": "freepi-test-key",
            "GROQ_API_KEY": "groq-test-key",
            "FREEPI_MODEL": "deepseek-v4.1-flash",
            "GROQ_MODEL": "openai/gpt-oss-20b",
        }, clear=True), patch("hunter350.ai_analysis._call_freepi", return_value='{"recommendations":[]}') as freepi, patch(
            "hunter350.ai_analysis._call_groq", return_value='{"recommendations":[]}'
        ) as groq:
            result = ai_analysis.test_ai_provider_connections()
        self.assertIn("freepi=PASS", result)
        self.assertIn("groq=PASS", result)
        freepi.assert_called_once()
        groq.assert_called_once()

    def test_combined_preflight_reports_missing_provider_key(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": "groq-test-key"}, clear=True), patch(
            "hunter350.ai_analysis._call_groq", return_value='{"recommendations":[]}'
        ):
            with self.assertRaisesRegex(RuntimeError, "freepi=NOT_CONFIGURED"):
                ai_analysis.test_ai_provider_connections()

    def test_incomplete_responses_api_result_is_not_accepted_as_text(self):
        fake = SimpleNamespace(
            status="incomplete",
            incomplete_details=SimpleNamespace(reason="max_output_tokens"),
            output_text='{"recommendations":',
        )
        with patch("hunter350.ai_analysis.OpenAI") as sdk:
            sdk.return_value.responses.create.return_value = fake
            with self.assertRaises(ai_analysis.IncompleteProviderResponse):
                ai_analysis._call_groq("prompt", "secret", "openai/gpt-oss-20b")

    def test_operator_preflight_fails_clearly_when_key_missing(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "GROQ_API_KEY is not set"):
                ai_analysis.test_groq_connection()

    def test_research_call_uses_responses_sdk_and_structured_json(self):
        fake = SimpleNamespace(output_text='{"recommendations":[]}')
        with patch("hunter350.ai_analysis.OpenAI") as sdk:
            sdk.return_value.responses.create.return_value = fake
            result = ai_analysis._call_groq("sanitized research prompt", "secret", "openai/gpt-oss-20b")

        self.assertEqual(result, '{"recommendations":[]}')
        sdk.assert_called_once_with(
            api_key="secret",
            base_url="https://api.groq.com/openai/v1",
            timeout=90.0,
            max_retries=0,
        )
        kwargs = sdk.return_value.responses.create.call_args.kwargs
        self.assertEqual(kwargs["model"], "openai/gpt-oss-20b")
        self.assertEqual(kwargs["input"], "sanitized research prompt")
        self.assertEqual(kwargs["text"]["format"]["type"], "json_schema")
        self.assertEqual(kwargs["text"]["format"]["schema"]["required"], ["recommendations"])


if __name__ == "__main__":
    unittest.main()
