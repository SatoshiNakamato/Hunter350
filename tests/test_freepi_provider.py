"""FreePI provider routing: the only active AI provider for Hunter350."""
import json
import os
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from hunter350 import ai_analysis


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

FREEPI_ENV = {
    "HUNTER350_AI_PROVIDER": "auto",
    "FREEPI_API_KEY": "test-freepi",
    "FREEPI_MODEL": "deepseek-v4.1-flash",
}


class FreePIProviderRoutingTests(unittest.TestCase):
    def test_auto_mode_selects_freepi_only(self):
        with patch.dict(os.environ, FREEPI_ENV, clear=True):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "freepi")
        self.assertEqual(
            candidates,
            [("freepi", "test-freepi", "deepseek-v4.1-flash")],
        )

    def test_without_a_key_no_provider_is_configured(self):
        with patch.dict(os.environ, {"HUNTER350_AI_PROVIDER": "freepi",
                                     "FREEPI_API_KEY": ""}, clear=True):
            candidates, mode = ai_analysis._configured_ai_providers(None, None, None, None)
        self.assertEqual(mode, "freepi")
        self.assertEqual(candidates, [])

    def test_stale_provider_names_resolve_to_freepi(self):
        for legacy in ("groq", "gemini", "lebrel", "random", "custom",
                       "kitty", "openai_compatible"):
            with self.subTest(legacy=legacy):
                with patch.dict(os.environ, {
                    "HUNTER350_AI_PROVIDER": legacy,
                    "FREEPI_API_KEY": "test-freepi",
                }, clear=True):
                    candidates, mode = ai_analysis._configured_ai_providers(
                        None, None, None, None
                    )
                self.assertEqual(mode, "freepi")
                self.assertEqual([row[0] for row in candidates], ["freepi"])

    def test_retired_providers_stay_blocked_while_freepi_is_available(self):
        with patch.dict(os.environ, {"FREEPI_API_KEY": "test-freepi",
                                     "FREEPI_MODEL": ""}, clear=True):
            self.assertTrue(ai_analysis._provider_available("freepi"))
        for retired in ("groq", "gemini", "lebrel", "custom", "kitty"):
            with self.subTest(retired=retired):
                self.assertFalse(
                    ai_analysis._provider_available(retired, key="k", model="m")
                )

    def test_freepi_provider_calls_the_documented_endpoint(self):
        opener = _opener_capturing(CHAT_OK)
        with patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            raw, attempts, _usage = ai_analysis._call_provider_with_retry(
                "freepi", "prompt", "test-freepi", "deepseek-v4.1-flash"
            )
        self.assertEqual(json.loads(raw), {"recommendations": []})
        self.assertEqual(attempts, 1)
        request = opener.open.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "https://inference.freepi.ai/v1/chat/completions",
        )
        self.assertEqual(request.get_header("Authorization"), "Bearer test-freepi")
        self.assertNotIn("test-freepi", request.full_url)

    def test_preflight_tests_only_the_freepi_api(self):
        with patch.dict(os.environ, FREEPI_ENV, clear=True), \
             patch("hunter350.ai_analysis._call_freepi",
                   return_value='{"recommendations": []}') as call:
            result = ai_analysis.test_ai_provider_connections()
        self.assertIn("freepi=PASS (deepseek-v4.1-flash)", result)
        call.assert_called_once()

    def test_preflight_reports_missing_configuration(self):
        with patch.dict(os.environ, {"FREEPI_API_KEY": ""}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "freepi=NOT_CONFIGURED; freeai=NOT_CONFIGURED"):
                ai_analysis.test_ai_provider_connections()

    def test_reasoning_effort_is_forwarded_to_freepi(self):
        opener = _opener_capturing(CHAT_OK)
        with patch.dict(os.environ, {**FREEPI_ENV,
                                     "HUNTER350_AI_REASONING_EFFORT": "max"},
                        clear=True), \
             patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            ai_analysis._call_freepi("prompt", "test-freepi", "deepseek-v4.1-flash")
        body = json.loads(opener.open.call_args.args[0].data)
        self.assertEqual(body["reasoning_effort"], "max")
        self.assertEqual(body["model"], "deepseek-v4.1-flash")

    def test_reasoning_effort_is_omitted_when_unset(self):
        opener = _opener_capturing(CHAT_OK)
        env = {k: v for k, v in os.environ.items()
               if k != "HUNTER350_AI_REASONING_EFFORT"}
        with patch.dict(os.environ, env, clear=True), \
             patch("hunter350.ai_analysis.safe_https_opener", return_value=opener):
            ai_analysis._call_freepi("prompt", "test-freepi", "deepseek-v4.1-flash")
        body = json.loads(opener.open.call_args.args[0].data)
        self.assertNotIn("reasoning_effort", body)

    def test_unknown_reasoning_effort_is_ignored(self):
        with patch.dict(os.environ, {"HUNTER350_AI_REASONING_EFFORT": "ultra"}):
            self.assertEqual(ai_analysis._reasoning_effort(), "")
        with patch.dict(os.environ, {"HUNTER350_AI_REASONING_EFFORT": ""}):
            self.assertEqual(ai_analysis._reasoning_effort(), "")

    def test_accepted_reasoning_levels(self):
        for level in ("none", "minimal", "low", "medium", "high", "xhigh", "max"):
            with self.subTest(level=level):
                with patch.dict(os.environ, {"HUNTER350_AI_REASONING_EFFORT": level}):
                    self.assertEqual(ai_analysis._reasoning_effort(), level)

    def test_model_override_replaces_the_configured_worker_model(self):
        with patch.dict(os.environ, FREEPI_ENV, clear=True):
            candidates, _mode = ai_analysis._configured_ai_providers(
                None, "particle-1", None, None
            )
        self.assertEqual(candidates, [("freepi", "test-freepi", "particle-1")])

    def test_engineering_agent_selects_the_brain_model(self):
        from hunter350 import engineering_agent
        with patch.dict(os.environ, {"HUNTER350_ENGINEERING_MODEL": "particle-1"}), \
             patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([], "freepi")) as mocked:
            with self.assertRaises(engineering_agent.EngineeringError):
                engineering_agent._provider_call("prompt")
        self.assertEqual(mocked.call_args.args[1], "particle-1")

    def test_signup_path_research_accepts_only_relative_safe_paths(self):
        raw = json.dumps({"paths": [
            {"path": "/api/v2/register", "fields": ["email", "password"]},
            {"path": "https://evil.example/register", "fields": ["email"]},
            {"path": "/register?next=https://evil.example", "fields": ["email"]},
            {"path": "/api/../admin", "fields": ["password"]},
            {"path": "//evil.example/path", "fields": ["email"]},
        ]})
        with patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "test-freepi", "deepseek-v4.1-flash")], "freepi")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   return_value=(raw, 1, {})), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            rows = ai_analysis.research_signup_paths({"app.example.com"})
        self.assertEqual(rows, [{"path": "/api/v2/register",
                                 "fields": ["email", "password"]}])

    def test_provider_runtime_status_reports_freepi_only(self):
        with patch.dict(os.environ, {"HUNTER350_AI_PROVIDER": "freepi",
                                     "FREEPI_API_KEY": "test-freepi"}, clear=True):
            status = ai_analysis.provider_runtime_status(now=1_800_000_000)
        self.assertEqual(status["mode"], "freepi")
        self.assertEqual(set(status["providers"]), {"freepi"})


class TestModelFallback(unittest.TestCase):
    def test_fallback_model_runs_when_primary_model_keeps_failing(self):
        calls = []

        def fake_call(_prompt, _key, model, timeout=90):
            calls.append(model)
            if model == "deepseek-v4.1-flash":
                raise HTTPError("https://x", 503, "Unavailable", {}, None)
            return '{"recommendations": []}'

        with (
            patch.dict(os.environ,
                       {"HUNTER350_AI_MODEL_FALLBACK": "glm-5.3-flash"}, clear=True),
            patch("hunter350.ai_analysis._call_freepi", side_effect=fake_call),
            patch("hunter350.ai_analysis.time.sleep"),
        ):
            raw, attempts, usage = ai_analysis._call_provider_with_retry(
                "freepi", "prompt", "key", "deepseek-v4.1-flash")
        self.assertIn("recommendations", raw)
        self.assertEqual(
            calls,
            ["deepseek-v4.1-flash", "deepseek-v4.1-flash", "glm-5.3-flash"],
        )
        self.assertEqual(usage.get("model"), "glm-5.3-flash")
        self.assertEqual(usage.get("model_fallback_from"), "deepseek-v4.1-flash")
        self.assertEqual(attempts, 3)

    def test_without_fallback_the_original_error_survives(self):
        calls = []

        def fake_call(_prompt, _key, _model, timeout=90):
            calls.append(_model)
            raise HTTPError("https://x", 503, "Unavailable", {}, None)

        env = {k: v for k, v in os.environ.items() if k != "HUNTER350_AI_MODEL_FALLBACK"}
        with (
            patch.dict(os.environ, env, clear=True),
            patch("hunter350.ai_analysis._call_freepi", side_effect=fake_call),
            patch("hunter350.ai_analysis.time.sleep"),
        ):
            with self.assertRaises(HTTPError) as ctx:
                ai_analysis._call_provider_with_retry(
                    "freepi", "prompt", "key", "deepseek-v4.1-flash")
        self.assertEqual(ctx.exception.code, 503)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
