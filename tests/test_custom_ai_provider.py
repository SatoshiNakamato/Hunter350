"""Opt-in custom OpenAI-compatible provider routing (e.g. an LLM router endpoint)."""
import json
import os
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from hunter350 import ai_analysis

CUSTOM_ENV = {
    "HUNTER350_AI_PROVIDER": "custom",
    "HUNTER350_AI_BASE_URL": "https://router.example/v1",
    "HUNTER350_AI_API_KEY": "custom-secret",
    "HUNTER350_AI_MODEL": "GLMeow",
}


class _Response:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self): return self

    def __exit__(self, *_args): return False

    def read(self, _size=-1):
        return json.dumps(self._payload).encode()


def _opener_capturing(payload):
    opener = Mock()
    opener.open.return_value = _Response(payload)
    return opener


CHAT_OK = {"choices": [{"message": {"content": '{"recommendations": []}'}}]}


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
        opener = _opener_capturing(CHAT_OK)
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

    def test_custom_provider_is_preferred_by_default_when_fully_configured(self):
        with patch.dict(os.environ, {
            "HUNTER350_AI_PROVIDER": "auto",
            "HUNTER350_AI_API_KEY": "custom-secret",
            "HUNTER350_AI_BASE_URL": "https://router.example/v1",
            "HUNTER350_AI_MODEL": "GLMeow",
            "FREEPI_API_KEY": "test-freepi",
        }):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "custom")
        self.assertEqual([row[0] for row in candidates], ["custom", "freepi"])

    def test_auto_without_custom_endpoint_keeps_freepi_only(self):
        with patch.dict(os.environ, {"HUNTER350_AI_PROVIDER": "auto"}), \
             patch.dict(os.environ, {"HUNTER350_AI_API_KEY": "", "HUNTER350_AI_BASE_URL": "",
                                     "HUNTER350_AI_MODEL": "", "FREEPI_API_KEY": "test-freepi"}):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "freepi")
        self.assertEqual([row[0] for row in candidates], ["freepi"])

    def test_explicit_custom_selection_is_custom_only(self):
        with patch.dict(os.environ, {**CUSTOM_ENV, "FREEPI_API_KEY": "test-freepi"}):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "custom")
        self.assertEqual([row[0] for row in candidates], ["custom"])

    def test_explicit_freepi_selection_stays_freepi_only(self):
        with patch.dict(os.environ, {**CUSTOM_ENV, "HUNTER350_AI_PROVIDER": "freepi",
                                     "FREEPI_API_KEY": "test-freepi"}):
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

    def test_preflight_uses_custom_by_default_when_configured(self):
        with patch.dict(os.environ, {
            **CUSTOM_ENV, "HUNTER350_AI_PROVIDER": "auto", "FREEPI_API_KEY": "test-freepi",
        }), patch("hunter350.ai_analysis._call_custom",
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

    def test_reasoning_effort_is_forwarded_to_the_custom_endpoint(self):
        opener = _opener_capturing(CHAT_OK)
        with patch.dict(os.environ, {**CUSTOM_ENV, "HUNTER350_AI_REASONING_EFFORT": "max"}), \
             patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            ai_analysis._call_custom("prompt", "custom-secret", "GLMeow")
        body = json.loads(opener.open.call_args.args[0].data)
        self.assertEqual(body["reasoning_effort"], "max")
        self.assertEqual(body["model"], "GLMeow")

    def test_unknown_reasoning_effort_is_ignored(self):
        with patch.dict(os.environ, {**CUSTOM_ENV, "HUNTER350_AI_REASONING_EFFORT": "ultra"}):
            self.assertEqual(ai_analysis._custom_reasoning_effort(), "")
        with patch.dict(os.environ, {**CUSTOM_ENV, "HUNTER350_AI_REASONING_EFFORT": ""}):
            self.assertEqual(ai_analysis._custom_reasoning_effort(), "")

    def test_gemini_reasoning_levels_are_accepted(self):
        for level in ("none", "minimal", "low", "medium", "high", "xhigh"):
            with self.subTest(level=level):
                with patch.dict(os.environ, {**CUSTOM_ENV, "HUNTER350_AI_REASONING_EFFORT": level}):
                    self.assertEqual(ai_analysis._custom_reasoning_effort(), level)

    def test_model_override_replaces_the_configured_worker_model(self):
        with patch.dict(os.environ, CUSTOM_ENV):
            candidates, _mode = ai_analysis._configured_ai_providers(
                None, "gemini-4-hydrogen", None, None
            )
        self.assertEqual(candidates, [("custom", "custom-secret", "gemini-4-hydrogen")])

    def test_model_override_applies_to_freepi_fallback_too(self):
        with patch.dict(os.environ, {
            "HUNTER350_AI_PROVIDER": "auto",
            "HUNTER350_AI_API_KEY": "", "HUNTER350_AI_BASE_URL": "", "HUNTER350_AI_MODEL": "",
            "FREEPI_API_KEY": "test-freepi",
        }):
            candidates, _mode = ai_analysis._configured_ai_providers(None, "brain-model", None, None)
        self.assertEqual(candidates, [("freepi", "test-freepi", "brain-model")])

    def test_engineering_agent_selects_the_brain_model(self):
        from hunter350 import engineering_agent
        with patch.dict(os.environ, {"HUNTER350_ENGINEERING_MODEL": "gemini-4-hydrogen"}), \
             patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([], "custom")) as mocked:
            with self.assertRaises(engineering_agent.EngineeringError):
                engineering_agent._provider_call("prompt")
        self.assertEqual(mocked.call_args.args[1], "gemini-4-hydrogen")


class TestModelFallback(unittest.TestCase):
    def test_fallback_model_runs_when_primary_model_keeps_failing(self):
        calls = []

        def fake_call(_prompt, _key, model):
            calls.append(model)
            if model == "gemini-4-hydrogen":
                raise HTTPError("https://x", 503, "Unavailable", {}, None)
            return '{"recommendations": []}'

        with (
            patch.dict(os.environ, {"HUNTER350_AI_MODEL_FALLBACK": "gemini-3.5-flash-lite"}),
            patch("hunter350.ai_analysis._call_custom", side_effect=fake_call),
            patch("hunter350.ai_analysis.time.sleep"),
        ):
            raw, attempts, usage = ai_analysis._call_provider_with_retry(
                "custom", "prompt", "key", "gemini-4-hydrogen")
        self.assertIn("recommendations", raw)
        self.assertEqual(
            calls,
            ["gemini-4-hydrogen", "gemini-4-hydrogen", "gemini-3.5-flash-lite"],
        )
        self.assertEqual(usage.get("model"), "gemini-3.5-flash-lite")
        self.assertEqual(usage.get("model_fallback_from"), "gemini-4-hydrogen")
        self.assertEqual(attempts, 3)

    def test_without_fallback_the_original_error_survives(self):
        calls = []

        def fake_call(_prompt, _key, _model):
            calls.append(_model)
            raise HTTPError("https://x", 503, "Unavailable", {}, None)

        env = {k: v for k, v in os.environ.items() if k != "HUNTER350_AI_MODEL_FALLBACK"}
        with (
            patch.dict(os.environ, env, clear=True),
            patch("hunter350.ai_analysis._call_custom", side_effect=fake_call),
            patch("hunter350.ai_analysis.time.sleep"),
        ):
            with self.assertRaises(HTTPError) as ctx:
                ai_analysis._call_provider_with_retry("custom", "prompt", "key", "gemini-4-hydrogen")
        self.assertEqual(ctx.exception.code, 503)
        self.assertEqual(len(calls), 2)


class TestKittyProvider(unittest.TestCase):
    def test_kitty_provider_selects_the_fixed_kitty_endpoint(self):
        env = {
            "HUNTER350_AI_PROVIDER": "kitty",
            "HUNTER350_AI_API_KEY": "kr-secret",
            "HUNTER350_AI_MODEL": "glmeow-5.3",
            "HUNTER350_AI_BASE_URL": "https://elsewhere.example/v1",
        }
        with patch.dict(os.environ, env, clear=True):
            providers, primary = ai_analysis._configured_ai_providers(None, None, None, None)
            with patch("hunter350.ai_analysis._call_openai_compatible",
                       return_value="meow") as call:
                raw = ai_analysis._call_kitty("prompt", "kr-secret", "glmeow-5.3")
        self.assertEqual(providers, [("kitty", "kr-secret", "glmeow-5.3")])
        self.assertEqual(primary, "kitty")
        self.assertEqual(raw, "meow")
        self.assertEqual(call.call_args.kwargs["base_url"], "https://kitty.jellyo.us/v1")
        self.assertEqual(call.call_args.kwargs["provider_name"], "Kitty")

    def test_kitty_is_opt_in_and_absent_from_auto_mode(self):
        env = {
            "HUNTER350_AI_PROVIDER": "auto",
            "HUNTER350_AI_API_KEY": "kr-secret",
            "HUNTER350_AI_MODEL": "glmeow-5.3",
            "FREEPI_API_KEY": "freepi-key",
        }
        with patch.dict(os.environ, env, clear=True):
            providers, primary = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual([name for name, _, _ in providers], ["freepi"])
        self.assertEqual(primary, "freepi")

    def test_kitty_without_key_and_model_yields_no_provider(self):
        env = {"HUNTER350_AI_PROVIDER": "kitty"}
        with patch.dict(os.environ, env, clear=True):
            providers, primary = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(providers, [])
        self.assertEqual(primary, "kitty")


if __name__ == "__main__":
    unittest.main()
