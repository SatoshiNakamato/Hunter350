"""Groq Responses API contract tests; never contact the live provider."""
import json
import os
import unittest
from unittest.mock import patch

from hunter350.ai_analysis import _call_groq, _configured_ai_providers


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit):
        return self.payload


class GroqResponsesApiTests(unittest.TestCase):
    def test_uses_documented_responses_endpoint_and_extracts_output_text(self):
        response = FakeResponse({
            "output": [{
                "type": "message",
                "content": [{"type": "output_text", "text": '{"recommendations": []}'}],
            }],
        })
        with patch("hunter350.ai_analysis.safe_https_opener") as opener:
            opener.return_value.open.return_value = response
            result = _call_groq("return JSON", "test-key", "openai/gpt-oss-20b")
        request = opener.return_value.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://api.groq.com/openai/v1/responses")
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(body["model"], "openai/gpt-oss-20b")
        self.assertEqual(body["input"], "return JSON")
        self.assertEqual(body["text"]["format"]["type"], "json_schema")
        self.assertEqual(body["text"]["format"]["name"], "hotd0g_recommendations")
        self.assertIn("recommendations", body["text"]["format"]["schema"]["properties"])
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
