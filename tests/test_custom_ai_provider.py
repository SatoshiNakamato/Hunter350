"""Opt-in custom OpenAI-compatible provider routing (e.g. an LLM router endpoint)."""
import json
import os
import unittest
from unittest.mock import Mock, patch

from hunter350 import ai_analysis

CUSTOM_ENV = {
    "HUNTER350_AI_PROVIDER": "custom",
    "HUNTER350_AI_BASE_URL": "https://router.example/v1",
    "HUNTER350_AI_API_KEY": "custom-secret",
    "HUNTER350_AI_MODEL": "GLMeow",
}


class CustomProviderRoutingTests(unittest.TestCase):
    def test_custom_mode_selects_the_configured_endpoint(self):
        with patch.dict(os.environ, CUSTOM_ENV):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "custom")
        self.assertEqual(candidates, [("custom", "custom-secret", "GLMeow")])

    def test_custom_mode_requires_base_url_key_and_model(self):
        for missing in ("HUNTER350_AI_BASE_URL", "HUNTER350_AI_API_KEY", "HUNTER350_AI_MODEL"):
            with self.subTest(missing=missing):
                with patch.dict(os.environ, {**CUSTOM_ENV, missing: ""}):
                    candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
                self.assertEqual(mode, "custom")
                self.assertEqual(candidates, [])

    def test_custom_provider_calls_the_configured_openai_compatible_endpoint(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self, _size=-1):
                return json.dumps({"choices": [{"message": {"content": '{"recommendations": []}'}}]}).encode()

        opener = Mock()
        opener.open.return_value = Response()
        with patch.dict(os.environ, CUSTOM_ENV), \
             patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            raw, attempts, _usage = ai_analysis._call_provider_with_retry(
                "custom", "prompt", "custom-secret", "GLMeow"
            )
        self.assertEqual(json.loads(raw), {"recommendations": []})
        self.assertEqual(attempts, 1)
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, "https://router.example/v1/chat/completions")
        self.assertEqual(request.get_header("Authorization"), "Bearer custom-secret")
        self.assertNotIn("custom-secret", request.full_url)

    def test_custom_provider_never_becomes_active_without_explicit_opt_in(self):
        with patch.dict(os.environ, {
            "HUNTER350_AI_PROVIDER": "auto",
            "HUNTER350_AI_API_KEY": "custom-secret",
            "HUNTER350_AI_BASE_URL": "https://router.example/v1",
            "HUNTER350_AI_MODEL": "GLMeow",
            "FREEPI_API_KEY": "test-freepi",
        }):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "freepi")
        self.assertEqual([row[0] for row in candidates], ["freepi"])

    def test_retired_providers_stay_blocked_while_custom_is_available(self):
        self.assertFalse(ai_analysis._provider_available("groq", key="k", model="m"))
        self.assertFalse(ai_analysis._provider_available("gemini", key="k", model="m"))
        self.assertFalse(ai_analysis._provider_available("lebrel", key="k", model="m"))
        self.assertTrue(ai_analysis._provider_available("custom", key="k", model="m"))

    def test_preflight_tests_the_custom_endpoint_when_selected(self):
        with patch.dict(os.environ, CUSTOM_ENV), \
             patch("hunter350.ai_analysis._call_custom",
                   return_value='{"recommendations": []}') as call:
            result = ai_analysis.test_ai_provider_connections()
        self.assertIn("custom=PASS (GLMeow)", result)
        call.assert_called_once()

    def test_preflight_reports_missing_custom_configuration(self):
        with patch.dict(os.environ, {"HUNTER350_AI_PROVIDER": "custom"}):
            with self.assertRaisesRegex(RuntimeError, "custom=NOT_CONFIGURED"):
                ai_analysis.test_ai_provider_connections()

    def test_retired_name_selection_still_redirects_to_freepi(self):
        with patch.dict(os.environ, {"FREEPI_API_KEY": "test-freepi"}):
            candidates, mode = ai_analysis._configured_ai_providers(
                None, None, "groq-test-key", "groq"
            )
        self.assertEqual(mode, "freepi")
        self.assertEqual([row[0] for row in candidates], ["freepi"])


if __name__ == "__main__":
    unittest.main()
