"""Engineering agent provider calls use a long read timeout and 3 attempts."""

import unittest
from unittest.mock import patch

from hunter350 import engineering_agent as agent


class ProviderTimeoutTests(unittest.TestCase):
    def test_provider_call_uses_long_timeout_and_three_attempts(self):
        captured = {}

        def fake_retry(name, prompt, key, model, timeout=90, max_attempts=None):
            captured["timeout"] = timeout
            captured["max_attempts"] = max_attempts
            return '{"summary":"s"}', 1, {}

        env = {"HUNTER350_AI_TIMEOUT_SECONDS": "240"}
        with patch.dict(agent.os.environ, env, clear=False), \
             patch.dict(agent.os.environ, {"FREEPI_API_KEY": "k"}, clear=False), \
             patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "k", "deepseek-v4.1-flash")], "freepi")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   side_effect=fake_retry), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            _raw, name = agent._provider_call("prompt")
        self.assertEqual(name, "freepi")
        self.assertEqual(captured["timeout"], 240)
        self.assertEqual(captured["max_attempts"], 3)
    def test_provider_call_clamps_insane_timeout(self):
        captured = {}

        def fake_retry(name, prompt, key, model, timeout=90, max_attempts=None):
            captured["timeout"] = timeout
            return "{}", 1, {}

        with patch.dict(agent.os.environ, {"HUNTER350_AI_TIMEOUT_SECONDS": "99999",
                                           "FREEPI_API_KEY": "k"}, clear=False), \
             patch("hunter350.ai_analysis._configured_ai_providers",
                   return_value=([("freepi", "k", "deepseek-v4.1-flash")], "freepi")), \
             patch("hunter350.ai_analysis._provider_available", return_value=True), \
             patch("hunter350.ai_analysis._call_provider_with_retry",
                   side_effect=fake_retry), \
             patch("hunter350.ai_analysis._clear_provider_failure"):
            agent._provider_call("prompt")
        self.assertEqual(captured["timeout"], 1500)

    def test_retry_threads_timeout_into_freepi_call(self):
        from hunter350 import ai_analysis

        captured = {}

        def fake_openai_compatible(prompt, key, model, *, base_url, provider_name,
                                   extra_body=None, timeout=90):
            captured["timeout"] = timeout
            return "{}"

        with patch.object(ai_analysis, "_call_openai_compatible",
                          side_effect=fake_openai_compatible):
            ai_analysis._call_freepi("p", "k", "deepseek-v4.1-flash", timeout=240)
        self.assertEqual(captured["timeout"], 240)


if __name__ == "__main__":
    unittest.main()
