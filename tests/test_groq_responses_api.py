"""Groq Responses API contract tests; never contact the live provider."""
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from hunter350.ai_analysis import _call_groq, _configured_ai_providers


class GroqResponsesApiTests(unittest.TestCase):
    def test_uses_documented_responses_endpoint_and_extracts_output_text(self):
        fake = SimpleNamespace(
            status="completed",
            incomplete_details=None,
            output_text='{"recommendations": []}',
        )
        with patch("hunter350.ai_analysis.OpenAI") as sdk:
            sdk.return_value.responses.create.return_value = fake
            result = _call_groq("return JSON", "test-key", "openai/gpt-oss-20b")
        sdk.assert_called_once_with(
            api_key="test-key",
            base_url="https://api.groq.com/openai/v1",
            timeout=90.0,
            max_retries=0,
        )
        kwargs = sdk.return_value.responses.create.call_args.kwargs
        self.assertEqual(kwargs["model"], "openai/gpt-oss-20b")
        self.assertEqual(kwargs["input"], "return JSON")
        self.assertEqual(kwargs["text"]["format"]["type"], "json_schema")
        self.assertEqual(kwargs["text"]["format"]["name"], "hotd0g_recommendations")
        self.assertIn("recommendations", kwargs["text"]["format"]["schema"]["properties"])
        self.assertEqual(result, '{"recommendations": []}')

    def test_groq_default_model_is_documented_20b_model(self):
        with patch.dict(os.environ, {
            "GROQ_API_KEY": "test-key",
            "HUNTER350_AI_PROVIDER": "groq",
        }, clear=False):
            candidates, mode = _configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "groq")
        self.assertEqual(candidates, [("groq", "test-key", "openai/gpt-oss-20b")])


if __name__ == "__main__":
    unittest.main()
